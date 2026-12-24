//! Sparse VHDX header inspection, path/ACL validation, and Windows VirtDisk helper.
//!
//! Pure-Rust VHDX header parsing (`[MS-VHDX]`) and SDDL ACL auditing compile and
//! run on both Linux and Windows. On Windows, dynamic VHDX creation uses
//! `VirtDisk.dll` (`CreateVirtualDisk`), which is available on all Windows 10/11
//! SKUs including Windows Home (`HyperV: Disabled`, `VMP: Enabled`).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// VHDX file signature at byte offset 0 (`[MS-VHDX]` section 2.2).
pub const VHDX_FILE_SIGNATURE: &[u8; 8] = b"vhdxfile";
/// VHDX header signature at offsets 64 KiB and 128 KiB.
pub const VHDX_HEADER_SIGNATURE: &[u8; 4] = b"head";
/// VHDX region table signature at offsets 192 KiB and 256 KiB.
pub const VHDX_REGION_SIGNATURE: &[u8; 4] = b"regi";

const HEADER1_OFFSET: usize = 0x1_0000;
const HEADER2_OFFSET: usize = 0x2_0000;
const REGION1_OFFSET: usize = 0x3_0000;
const REGION2_OFFSET: usize = 0x4_0000;
const MIN_VHDX_HEADER_READ: usize = 0x5_0000; // 320 KiB covers file id + both headers + both region tables

/// Minimum and maximum sparse VHDX sizes accepted by `berth-vmhost`.
pub const MIN_VHDX_SIZE_MB: u64 = 16;
pub const MAX_VHDX_SIZE_MB: u64 = 1_048_576; // 1 TiB

#[derive(Debug, Error)]
pub enum VhdxError {
    #[error("invalid VHDX path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("invalid VHDX size {size_mb} MiB (expected {MIN_VHDX_SIZE_MB}..={MAX_VHDX_SIZE_MB})")]
    InvalidSize { size_mb: u64 },

    #[error("invalid VHDX format: {0}")]
    InvalidFormat(String),

    #[error("disk ACL audit failed: {0}")]
    InsecureAcl(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(windows)]
    #[error("Windows VirtDisk/ACL API failed ({api}): error {code}")]
    Win32 { api: &'static str, code: u32 },
}

/// VHDX header size covered by CRC-32C (`[MS-VHDX]` section 2.2.2).
const VHDX_HEADER_SIZE: usize = 4096;
/// VHDX region table size covered by CRC-32C (`[MS-VHDX]` section 2.2.3.1).
const VHDX_REGION_TABLE_SIZE: usize = 65536;

/// Reflected Castagnoli polynomial for CRC-32C (`[MS-VHDX]` / RFC 3720).
const CRC32C_POLY_REVERSED: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REVERSED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Incrementally update a CRC-32C (Castagnoli) checksum with `bytes`.
pub fn crc32c_update(mut crc: u32, bytes: &[u8]) -> u32 {
    crc = !crc;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Compute the pure-Rust CRC-32C (Castagnoli `0x82F63B78`) checksum of `bytes`.
pub fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Compute CRC-32C over a VHDX header or region table with the 4-byte `Checksum`
/// field at byte offsets `4..8` treated as zero (`[MS-VHDX]` 2.2.2 / 2.2.3.1).
pub fn crc32c_with_zeroed_checksum(section: &[u8]) -> u32 {
    debug_assert!(section.len() >= 8);
    let crc = crc32c_update(0, &section[0..4]);
    let crc = crc32c_update(crc, &[0u8; 4]);
    crc32c_update(crc, &section[8..])
}

/// Summary extracted from a VHDX file header & region table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VhdxInfo {
    pub file_size_bytes: u64,
    pub active_header_index: u8,
    pub active_header_sequence: u64,
    pub vhdx_version: u16,
    pub active_header_checksum: u32,
    pub region_table_index: u8,
    pub region_entry_count: u32,
    pub region_table_checksum: u32,
}

/// Result of auditing a disk image's Windows SDDL DACL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskAclAudit {
    pub sddl: String,
    pub compliant: bool,
    pub violations: Vec<String>,
}

/// Validate that a host VHDX path is a safe local Windows `.vhdx` path.
pub fn validate_vhdx_path(path: &str) -> Result<(), VhdxError> {
    if path.is_empty() {
        return Err(VhdxError::InvalidPath {
            path: path.to_string(),
            reason: "path must not be empty".to_string(),
        });
    }
    if path.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(VhdxError::InvalidPath {
            path: path.to_string(),
            reason: "path contains control or NUL characters".to_string(),
        });
    }
    // Reject UNC network paths (`\\server\share`) while allowing local `\\?\C:\...`.
    if path.starts_with(r"\\") && !path.starts_with(r"\\?\") {
        return Err(VhdxError::InvalidPath {
            path: path.to_string(),
            reason: "UNC network shares are not allowed for VM disk paths".to_string(),
        });
    }
    let normalized = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = normalized.as_bytes();
    let has_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !has_drive {
        return Err(VhdxError::InvalidPath {
            path: path.to_string(),
            reason: "must be an absolute Windows drive path (e.g. C:\\...\\disk.vhdx)".to_string(),
        });
    }
    if normalized
        .split(['\\', '/'])
        .any(|component| component == "..")
    {
        return Err(VhdxError::InvalidPath {
            path: path.to_string(),
            reason: "path traversal ('..') is forbidden".to_string(),
        });
    }
    if !normalized.to_ascii_lowercase().ends_with(".vhdx") {
        return Err(VhdxError::InvalidPath {
            path: path.to_string(),
            reason: "disk image must have a .vhdx extension".to_string(),
        });
    }
    Ok(())
}

/// Inspect the first >=320 KiB of a VHDX file buffer and verify `[MS-VHDX]` structure.
pub fn inspect_vhdx_bytes(buf: &[u8], file_size_bytes: u64) -> Result<VhdxInfo, VhdxError> {
    if buf.len() < MIN_VHDX_HEADER_READ {
        return Err(VhdxError::InvalidFormat(format!(
            "buffer too small ({} bytes; VHDX header section requires at least {MIN_VHDX_HEADER_READ} bytes)",
            buf.len()
        )));
    }
    if &buf[0..8] != VHDX_FILE_SIGNATURE {
        return Err(VhdxError::InvalidFormat(
            "missing 'vhdxfile' signature at offset 0".to_string(),
        ));
    }

    let h1 = parse_vhdx_header(&buf[HEADER1_OFFSET..HEADER1_OFFSET + VHDX_HEADER_SIZE]);
    let h2 = parse_vhdx_header(&buf[HEADER2_OFFSET..HEADER2_OFFSET + VHDX_HEADER_SIZE]);

    let (active_header_index, active_header_sequence, vhdx_version, active_header_checksum) = match (
        h1, h2,
    ) {
        (Some((seq1, ver1, crc1)), Some((seq2, ver2, crc2))) => {
            if seq2 >= seq1 {
                (2, seq2, ver2, crc2)
            } else {
                (1, seq1, ver1, crc1)
            }
        }
        (Some((seq1, ver1, crc1)), None) => (1, seq1, ver1, crc1),
        (None, Some((seq2, ver2, crc2))) => (2, seq2, ver2, crc2),
        (None, None) => {
            return Err(VhdxError::InvalidFormat(
                    "neither VHDX header 1 nor header 2 is valid (signature/CRC-32C/version check failed)".to_string(),
                ));
        }
    };

    let r1 = parse_region_table(&buf[REGION1_OFFSET..REGION1_OFFSET + VHDX_REGION_TABLE_SIZE]);
    let r2 = parse_region_table(&buf[REGION2_OFFSET..REGION2_OFFSET + VHDX_REGION_TABLE_SIZE]);
    let (region_table_index, region_entry_count, region_table_checksum) = match (r1, r2) {
        (Some((count, crc)), _) => (1, count, crc),
        (None, Some((count, crc))) => (2, count, crc),
        (None, None) => {
            return Err(VhdxError::InvalidFormat(
                "neither VHDX region table 1 nor 2 is valid (signature/CRC-32C/entry count check failed)".to_string(),
            ));
        }
    };

    Ok(VhdxInfo {
        file_size_bytes,
        active_header_index,
        active_header_sequence,
        vhdx_version,
        active_header_checksum,
        region_table_index,
        region_entry_count,
        region_table_checksum,
    })
}

/// Validate a 4 KiB `[MS-VHDX]` Header section (section 2.2.2):
/// - `Signature[0..4]` == `"head"`
/// - `Checksum[4..8]` == CRC-32C over all 4096 bytes with `Checksum` zeroed
/// - `SequenceNumber[8..16]` (u64 LE)
/// - `FileWriteGuid[16..32]`, `DataWriteGuid[32..48]`, `LogGuid[48..64]`
/// - `LogVersion[64..66]` (MUST be 0 if `LogGuid` is non-zero)
/// - `Version[66..68]` (MUST be 1)
/// - `LogLength[68..72]`, `LogOffset[72..80]`
fn parse_vhdx_header(section: &[u8]) -> Option<(u64, u16, u32)> {
    if section.len() != VHDX_HEADER_SIZE || &section[0..4] != VHDX_HEADER_SIGNATURE {
        return None;
    }
    let stored_checksum = u32::from_le_bytes(section[4..8].try_into().ok()?);
    let computed_checksum = crc32c_with_zeroed_checksum(section);
    if stored_checksum != computed_checksum {
        return None;
    }
    let sequence = u64::from_le_bytes(section[8..16].try_into().ok()?);
    let log_guid = &section[48..64];
    let log_version = u16::from_le_bytes(section[64..66].try_into().ok()?);
    if log_guid.iter().any(|&b| b != 0) && log_version != 0 {
        return None;
    }
    let version = u16::from_le_bytes(section[66..68].try_into().ok()?);
    if version != 1 {
        return None;
    }
    Some((sequence, version, stored_checksum))
}

/// Validate a 64 KiB `[MS-VHDX]` Region Table (section 2.2.3.1):
/// - `Signature[0..4]` == `"regi"`
/// - `Checksum[4..8]` == CRC-32C over all 65536 bytes with `Checksum` zeroed
/// - `EntryCount[8..12]` in `1..=2047`
/// - `Reserved[12..16]` == 0
fn parse_region_table(section: &[u8]) -> Option<(u32, u32)> {
    if section.len() != VHDX_REGION_TABLE_SIZE || &section[0..4] != VHDX_REGION_SIGNATURE {
        return None;
    }
    let stored_checksum = u32::from_le_bytes(section[4..8].try_into().ok()?);
    let computed_checksum = crc32c_with_zeroed_checksum(section);
    if stored_checksum != computed_checksum {
        return None;
    }
    let entry_count = u32::from_le_bytes(section[8..12].try_into().ok()?);
    // [MS-VHDX] limits EntryCount to <= 2047.
    if entry_count == 0 || entry_count > 2047 {
        return None;
    }
    let reserved = u32::from_le_bytes(section[12..16].try_into().ok()?);
    if reserved != 0 {
        return None;
    }
    Some((entry_count, stored_checksum))
}

/// Open a VHDX file on disk and inspect its `[MS-VHDX]` headers.
pub fn inspect_vhdx_file(path: &Path) -> Result<VhdxInfo, VhdxError> {
    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();
    let mut buf = vec![0u8; MIN_VHDX_HEADER_READ];
    file.read_exact(&mut buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            VhdxError::InvalidFormat(format!(
                "file too small ({file_size} bytes; need at least {MIN_VHDX_HEADER_READ} bytes)"
            ))
        } else {
            VhdxError::Io(e)
        }
    })?;
    inspect_vhdx_bytes(&buf, file_size)
}

/// Build a strict SDDL string for a VM VHDX image owned by `owner_sid`.
///
/// Grants Full Access to SYSTEM (`SY`) and Builtin Administrators (`BA`), and either
/// Read-Only (`FR`) or Full Access (`FA`) to both `owner_sid` and
/// `NT VIRTUAL MACHINE\Virtual Machines` (`S-1-5-83-0`) with inheritance blocked (`D:P`)
/// so `vmcompute.exe` can mount the VHDX cleanly while passing [`audit_disk_sddl`].
pub fn build_disk_sddl(owner_sid: &str, read_only: bool) -> Result<String, VhdxError> {
    crate::pipe_acl::validate_sid_string(owner_sid)
        .map_err(|e| VhdxError::InsecureAcl(format!("invalid owner SID: {e}")))?;
    let access_rights = if read_only { "FR" } else { "FA" };
    Ok(format!(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;{access_rights};;;{owner_sid})(A;;{access_rights};;;S-1-5-83-0)"
    ))
}

/// Audit a Windows SDDL string for a VM disk image against broad-principal access.
///
/// Rejects any Allow ACE granting access to Everyone (`WD`), Authenticated Users (`AU`),
/// Builtin Users (`BU`), Anonymous (`AN`), or World/Users SIDs (`S-1-1-0`, `S-1-5-11`,
/// `S-1-5-7`, `S-1-5-32-545`), and checks that the DACL is protected (`P`) or strictly
/// limited to `SY`, `BA`, and `allowed_owner_sid`.
pub fn audit_disk_sddl(sddl: &str, allowed_owner_sid: &str) -> Result<DiskAclAudit, VhdxError> {
    crate::pipe_acl::validate_sid_string(allowed_owner_sid)
        .map_err(|e| VhdxError::InsecureAcl(format!("invalid allowed owner SID: {e}")))?;

    let dacl_start = sddl
        .find("D:")
        .ok_or_else(|| VhdxError::InsecureAcl("SDDL missing D: DACL section".to_string()))?;
    let rest = &sddl[dacl_start + 2..];
    let dacl = match rest.find("S:") {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    let mut violations = Vec::new();
    let header_end = dacl.find('(').unwrap_or(dacl.len());
    let dacl_flags = &dacl[..header_end];
    if !dacl_flags.contains('P') {
        violations.push("DACL is not protected (missing D:P flag)".to_string());
    }

    let mut ace_count = 0usize;
    let mut remainder = &dacl[header_end..];
    while let Some(open) = remainder.find('(') {
        let after_open = &remainder[open + 1..];
        let Some(close) = after_open.find(')') else {
            violations.push("unterminated ACE in DACL".to_string());
            break;
        };
        let ace = &after_open[..close];
        remainder = &after_open[close + 1..];
        ace_count += 1;

        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() != 6 {
            violations.push(format!("malformed ACE '{ace}'"));
            continue;
        }
        let ace_type = parts[0];
        let trustee = parts[5];

        // Only inspect Allow ACEs (`A`, `OA`).
        if ace_type == "A" || ace_type == "OA" {
            let forbidden = matches!(
                trustee,
                "WD" | "AU"
                    | "BU"
                    | "AN"
                    | "BG"
                    | "IU"
                    | "S-1-1-0"
                    | "S-1-5-11"
                    | "S-1-5-7"
                    | "S-1-5-32-545"
            );
            let allowed_trustee = trustee == "SY"
                || trustee == "BA"
                || trustee == "CO"
                || trustee == "S-1-5-18"
                || trustee == "S-1-5-32-544"
                || trustee.eq_ignore_ascii_case(allowed_owner_sid)
                || trustee.starts_with("S-1-5-83-"); // NT VIRTUAL MACHINE\<VmId>

            if forbidden || !allowed_trustee {
                violations.push(format!(
                    "disallowed Allow ACE trustee '{trustee}' in ({ace})"
                ));
            }
        }
    }

    if ace_count == 0 {
        violations.push("DACL contains zero ACEs".to_string());
    }

    Ok(DiskAclAudit {
        sddl: sddl.to_string(),
        compliant: violations.is_empty(),
        violations,
    })
}

#[cfg(windows)]
mod win_imp {
    use super::{
        DiskAclAudit, MAX_VHDX_SIZE_MB, MIN_VHDX_SIZE_MB, VhdxError, audit_disk_sddl,
        build_disk_sddl, validate_vhdx_path,
    };
    use crate::hvsocket::WinGuid;
    use std::ffi::c_void;
    use std::mem::zeroed;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use uuid::Uuid;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const VIRTUAL_STORAGE_TYPE_DEVICE_VHDX: u32 = 3;
    const CREATE_VIRTUAL_DISK_VERSION_2: u32 = 2;
    const VIRTUAL_DISK_ACCESS_NONE: u32 = 0;
    const CREATE_VIRTUAL_DISK_FLAG_NONE: u32 = 0; // dynamic (sparse) VHDX
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;
    const ERROR_SUCCESS: u32 = 0;

    /// `VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT`: `{EC984AEC-A0F9-47E9-901F-71415A66345B}`.
    const VENDOR_MICROSOFT: WinGuid = WinGuid {
        data1: 0xEC98_4AEC,
        data2: 0xA0F9,
        data3: 0x47E9,
        data4: [0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B],
    };

    #[repr(C)]
    struct VirtualStorageType {
        device_id: u32,
        vendor_id: WinGuid,
    }

    #[repr(C)]
    struct CreateVirtualDiskParametersV2 {
        unique_id: WinGuid,
        maximum_size: u64,
        block_size_in_bytes: u32,
        sector_size_in_bytes: u32,
        physical_sector_size_in_bytes: u32,
        parent_path: *const u16,
        source_path: *const u16,
        open_flags: u32,
        parent_virtual_storage_type: VirtualStorageType,
        source_virtual_storage_type: VirtualStorageType,
        resiliency_guid: WinGuid,
    }

    #[repr(C)]
    struct CreateVirtualDiskParameters {
        version: u32,
        version2: CreateVirtualDiskParametersV2,
    }

    type FnCreateVirtualDisk = unsafe extern "system" fn(
        virtual_storage_type: *const VirtualStorageType,
        path: *const u16,
        virtual_disk_access_mask: u32,
        security_descriptor: *const c_void,
        flags: u32,
        provider_specific_flags: u32,
        parameters: *const CreateVirtualDiskParameters,
        overlapped: *mut c_void,
        handle: *mut *mut c_void,
    ) -> u32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *const c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *const c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Allocated by advapi32 via LocalAlloc; freed once via LocalFree.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Create a sparse (dynamic) VHDX image using Windows `VirtDisk.dll`.
    pub fn create_sparse_vhdx(path: &Path, size_mb: u64) -> Result<(), VhdxError> {
        let path_str = path.to_string_lossy();
        validate_vhdx_path(&path_str)?;
        if !(MIN_VHDX_SIZE_MB..=MAX_VHDX_SIZE_MB).contains(&size_mb) {
            return Err(VhdxError::InvalidSize { size_mb });
        }

        let dll_wide: Vec<u16> = "VirtDisk.dll\0".encode_utf16().collect();
        // SAFETY: LOAD_LIBRARY_SEARCH_SYSTEM32 loads only the trusted System32 VirtDisk.dll.
        let module =
            unsafe { LoadLibraryExW(dll_wide.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(VhdxError::Win32 {
                api: "LoadLibraryExW(VirtDisk.dll)",
                code: unsafe { GetLastError() },
            });
        }

        let proc_ptr =
            unsafe { GetProcAddress(module, c"CreateVirtualDisk".as_ptr().cast::<u8>()) };
        if proc_ptr.is_null() {
            let code = unsafe { GetLastError() };
            unsafe {
                FreeLibrary(module);
            }
            return Err(VhdxError::Win32 {
                api: "GetProcAddress(CreateVirtualDisk)",
                code,
            });
        }

        // SAFETY: `CreateVirtualDisk` export matches `FnCreateVirtualDisk` from `virtdisk.h`.
        let create_fn: FnCreateVirtualDisk = unsafe { std::mem::transmute(proc_ptr) };

        let storage_type = VirtualStorageType {
            device_id: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            vendor_id: VENDOR_MICROSOFT,
        };
        let mut params: CreateVirtualDiskParameters = unsafe { zeroed() };
        params.version = CREATE_VIRTUAL_DISK_VERSION_2;
        params.version2.unique_id = WinGuid::from_uuid(Uuid::new_v4());
        params.version2.maximum_size = size_mb * 1024 * 1024;
        params.version2.block_size_in_bytes = 0; // default 32 MiB VHDX block size
        params.version2.sector_size_in_bytes = 512;
        params.version2.physical_sector_size_in_bytes = 4096;

        let wide_path = to_wide_nul(path.as_os_str());
        let mut handle: *mut c_void = null_mut();
        // SAFETY: All pointers remain valid for the synchronous CreateVirtualDisk call.
        let status = unsafe {
            create_fn(
                &storage_type,
                wide_path.as_ptr(),
                VIRTUAL_DISK_ACCESS_NONE,
                null(),
                CREATE_VIRTUAL_DISK_FLAG_NONE,
                0,
                &params,
                null_mut(),
                &mut handle,
            )
        };

        if !handle.is_null() {
            unsafe {
                CloseHandle(handle);
            }
        }
        unsafe {
            FreeLibrary(module);
        }

        if status != ERROR_SUCCESS {
            return Err(VhdxError::Win32 {
                api: "CreateVirtualDisk",
                code: status,
            });
        }
        Ok(())
    }

    /// Query the live Windows DACL of `path` and audit it against `allowed_owner_sid`.
    pub fn validate_disk_path_acl(
        path: &Path,
        allowed_owner_sid: &str,
    ) -> Result<DiskAclAudit, VhdxError> {
        let wide_path = to_wide_nul(path.as_os_str());
        let mut sd: *mut c_void = null_mut();
        // SAFETY: Output security descriptor is freed via LocalFree below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(VhdxError::Win32 {
                api: "GetNamedSecurityInfoW",
                code: status,
            });
        }

        let mut sddl_ptr: *mut u16 = null_mut();
        let mut sddl_len: u32 = 0;
        // SAFETY: `sd` is valid from GetNamedSecurityInfoW; `sddl_ptr` is freed via LocalFree.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                &mut sddl_len,
            )
        };
        let last_err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        unsafe {
            LocalFree(sd);
        }
        if ok == 0 || sddl_ptr.is_null() {
            return Err(VhdxError::Win32 {
                api: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
                code: last_err,
            });
        }

        // SAFETY: `sddl_ptr` is a NUL-terminated UTF-16 string allocated by advapi32.
        let sddl = unsafe {
            let mut len = 0usize;
            while *sddl_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sddl_ptr, len);
            let s = String::from_utf16_lossy(slice);
            LocalFree(sddl_ptr.cast::<c_void>());
            s
        };

        audit_disk_sddl(&sddl, allowed_owner_sid)
    }

    /// Stamp a strict Protected DACL (`D:P(...)`) onto `path` granting access to
    /// `SY`, `BA`, `owner_sid`, and `NT VIRTUAL MACHINE\Virtual Machines` (`S-1-5-83-0`).
    pub fn apply_disk_acl(
        path: &Path,
        owner_sid: &str,
        read_only: bool,
    ) -> Result<String, VhdxError> {
        let path_str = path.to_string_lossy();
        validate_vhdx_path(&path_str)?;
        let sddl = build_disk_sddl(owner_sid, read_only)?;

        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = null_mut();
        // SAFETY: Output security descriptor is owned by `LocalMemGuard` and freed via LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(VhdxError::Win32 {
                api: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code: unsafe { GetLastError() },
            });
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut p_dacl: *mut c_void = null_mut();
        // SAFETY: `sd` stays alive via `_sd_guard` for the duration of SetNamedSecurityInfoW.
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
        };
        if got_dacl == 0 || dacl_present == 0 || p_dacl.is_null() {
            return Err(VhdxError::Win32 {
                api: "GetSecurityDescriptorDacl",
                code: unsafe { GetLastError() },
            });
        }

        let wide_path = to_wide_nul(path.as_os_str());
        // SAFETY: Sets a protected DACL (blocking inheritance) on the validated local VHDX file.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                p_dacl,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(VhdxError::Win32 {
                api: "SetNamedSecurityInfoW",
                code: status,
            });
        }
        Ok(sddl)
    }
}

#[cfg(windows)]
pub use win_imp::{apply_disk_acl, create_sparse_vhdx, validate_disk_path_acl};

#[cfg(test)]
mod tests {
    use super::*;

    fn write_vhdx_header(
        section: &mut [u8],
        seq: u64,
        version: u16,
        log_version: u16,
        log_length: u32,
        log_offset: u64,
    ) {
        section.fill(0);
        section[0..4].copy_from_slice(VHDX_HEADER_SIGNATURE);
        section[8..16].copy_from_slice(&seq.to_le_bytes());
        section[64..66].copy_from_slice(&log_version.to_le_bytes());
        section[66..68].copy_from_slice(&version.to_le_bytes());
        section[68..72].copy_from_slice(&log_length.to_le_bytes());
        section[72..80].copy_from_slice(&log_offset.to_le_bytes());
        let crc = crc32c_with_zeroed_checksum(section);
        section[4..8].copy_from_slice(&crc.to_le_bytes());
    }

    fn write_region_table(section: &mut [u8], entry_count: u32) {
        section.fill(0);
        section[0..4].copy_from_slice(VHDX_REGION_SIGNATURE);
        section[8..12].copy_from_slice(&entry_count.to_le_bytes());
        let crc = crc32c_with_zeroed_checksum(section);
        section[4..8].copy_from_slice(&crc.to_le_bytes());
    }

    fn synthetic_vhdx_header(seq1: u64, seq2: u64, region_entries: u32) -> Vec<u8> {
        let mut buf = vec![0u8; MIN_VHDX_HEADER_READ];
        buf[0..8].copy_from_slice(VHDX_FILE_SIGNATURE);

        // Realistic MS-VHDX headers: Version=1 at offset 66..68, LogLength=1 MiB (0x0010_0000)
        // at offset 68..72 (leaving bytes 68..70 as 0x0000, catching any 68..70 offset regression).
        write_vhdx_header(
            &mut buf[HEADER1_OFFSET..HEADER1_OFFSET + VHDX_HEADER_SIZE],
            seq1,
            1,
            0,
            1024 * 1024,
            1024 * 1024,
        );
        write_vhdx_header(
            &mut buf[HEADER2_OFFSET..HEADER2_OFFSET + VHDX_HEADER_SIZE],
            seq2,
            1,
            0,
            1024 * 1024,
            1024 * 1024,
        );

        // Region tables 1 & 2 with valid 64 KiB CRC-32C checksums.
        write_region_table(
            &mut buf[REGION1_OFFSET..REGION1_OFFSET + VHDX_REGION_TABLE_SIZE],
            region_entries,
        );
        write_region_table(
            &mut buf[REGION2_OFFSET..REGION2_OFFSET + VHDX_REGION_TABLE_SIZE],
            region_entries,
        );
        buf
    }

    #[test]
    fn crc32c_matches_rfc3720_test_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0x00u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        let inc: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&inc), 0x46DD_794E);
        let dec: Vec<u8> = (0u8..32).rev().collect();
        assert_eq!(crc32c(&dec), 0x113F_DB5C);
    }

    #[test]
    fn vhdx_path_validation_allows_local_and_rejects_unsafe() {
        assert!(validate_vhdx_path(r"C:\ProgramData\Berth\layer1.vhdx").is_ok());
        assert!(validate_vhdx_path(r"\\?\D:\vm\workspace.VHDX").is_ok());

        assert!(validate_vhdx_path("").is_err());
        assert!(validate_vhdx_path(r"\\fileserver\share\disk.vhdx").is_err());
        assert!(validate_vhdx_path(r"C:\Berth\..\escape.vhdx").is_err());
        assert!(validate_vhdx_path(r"C:\Berth\disk.raw").is_err());
        assert!(validate_vhdx_path("relative\\disk.vhdx").is_err());
        assert!(validate_vhdx_path("C:\\Berth\\bad\0.vhdx").is_err());
    }

    #[test]
    fn vhdx_binary_inspection_picks_higher_sequence_header() {
        let buf = synthetic_vhdx_header(4, 9, 2);
        // Verify realistic LogLength=1 MiB puts 0x0000 at bytes 68..70 while Version=1 is at 66..68.
        assert_eq!(&buf[HEADER2_OFFSET + 66..HEADER2_OFFSET + 68], &[1, 0]);
        assert_eq!(&buf[HEADER2_OFFSET + 68..HEADER2_OFFSET + 70], &[0, 0]);

        let info = inspect_vhdx_bytes(&buf, 4 * 1024 * 1024).unwrap();
        assert_eq!(info.active_header_index, 2);
        assert_eq!(info.active_header_sequence, 9);
        assert_eq!(info.vhdx_version, 1);
        assert_eq!(info.region_table_index, 1);
        assert_eq!(info.region_entry_count, 2);
        assert_eq!(
            info.active_header_checksum,
            u32::from_le_bytes(
                buf[HEADER2_OFFSET + 4..HEADER2_OFFSET + 8]
                    .try_into()
                    .unwrap()
            )
        );
        assert_eq!(
            info.region_table_checksum,
            u32::from_le_bytes(
                buf[REGION1_OFFSET + 4..REGION1_OFFSET + 8]
                    .try_into()
                    .unwrap()
            )
        );
    }

    #[test]
    fn vhdx_binary_inspection_enforces_crc32c_and_falls_back_to_valid_copy() {
        // Flip a bit in Header 2 (near end of the 4 KiB header) -> must reject H2 and fall back to H1.
        let mut buf = synthetic_vhdx_header(4, 9, 2);
        buf[HEADER2_OFFSET + 4095] ^= 0x01;
        let info = inspect_vhdx_bytes(&buf, 4 * 1024 * 1024).unwrap();
        assert_eq!(info.active_header_index, 1);
        assert_eq!(info.active_header_sequence, 4);

        // Corrupt Header 1 as well -> must fail closed.
        buf[HEADER1_OFFSET + 100] ^= 0x80;
        assert!(inspect_vhdx_bytes(&buf, 4 * 1024 * 1024).is_err());

        // Flip a bit in Region Table 1 (near end of the 64 KiB table) -> fall back to Region Table 2.
        let mut buf2 = synthetic_vhdx_header(4, 9, 2);
        buf2[REGION1_OFFSET + VHDX_REGION_TABLE_SIZE - 1] ^= 0x01;
        let info2 = inspect_vhdx_bytes(&buf2, 4 * 1024 * 1024).unwrap();
        assert_eq!(info2.region_table_index, 2);
        assert_eq!(info2.region_entry_count, 2);

        // Corrupt Region Table 2 as well -> must fail closed.
        buf2[REGION2_OFFSET + 16] ^= 0x01;
        assert!(inspect_vhdx_bytes(&buf2, 4 * 1024 * 1024).is_err());
    }

    #[test]
    fn vhdx_binary_inspection_rejects_bad_version_magic_and_truncated() {
        let mut buf = synthetic_vhdx_header(1, 2, 2);
        // Replace both headers with Version=2 and valid CRC-32C -> must still reject.
        write_vhdx_header(
            &mut buf[HEADER1_OFFSET..HEADER1_OFFSET + VHDX_HEADER_SIZE],
            1,
            2,
            0,
            1024 * 1024,
            1024 * 1024,
        );
        write_vhdx_header(
            &mut buf[HEADER2_OFFSET..HEADER2_OFFSET + VHDX_HEADER_SIZE],
            2,
            0,
            0,
            1024 * 1024,
            1024 * 1024,
        );
        assert!(inspect_vhdx_bytes(&buf, 4 * 1024 * 1024).is_err());

        let mut buf2 = synthetic_vhdx_header(1, 2, 2);
        buf2[0] = b'X';
        assert!(inspect_vhdx_bytes(&buf2, 4096).is_err());
        assert!(inspect_vhdx_bytes(&[0u8; 1024], 1024).is_err());
    }

    #[test]
    fn disk_sddl_builder_and_audit_enforce_strict_acls() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1001";
        let sddl_ro = build_disk_sddl(sid, true).unwrap();
        assert_eq!(
            sddl_ro,
            format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})(A;;FR;;;S-1-5-83-0)")
        );
        let audit_ro = audit_disk_sddl(&sddl_ro, sid).unwrap();
        assert!(audit_ro.compliant, "violations: {:?}", audit_ro.violations);

        let sddl_rw = build_disk_sddl(sid, false).unwrap();
        assert_eq!(
            sddl_rw,
            format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})(A;;FA;;;S-1-5-83-0)")
        );
        let audit_rw = audit_disk_sddl(&sddl_rw, sid).unwrap();
        assert!(audit_rw.compliant, "violations: {:?}", audit_rw.violations);

        let permissive = format!("D:P(A;;FA;;;SY)(A;;FA;;;WD)(A;;FA;;;{sid})");
        let bad = audit_disk_sddl(&permissive, sid).unwrap();
        assert!(!bad.compliant);
        assert!(bad.violations.iter().any(|v| v.contains("WD")));

        let unprotected = format!("D:(A;;FA;;;SY)(A;;FA;;;{sid})");
        let bad2 = audit_disk_sddl(&unprotected, sid).unwrap();
        assert!(!bad2.compliant);
        assert!(bad2.violations.iter().any(|v| v.contains("D:P")));
    }
}
