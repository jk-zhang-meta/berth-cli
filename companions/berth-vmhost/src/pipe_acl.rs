//! Hardened Windows Named Pipe server (`\\.\pipe\Berth\<UserSID>`), SID SDDL
//! enforcement, post-connect client SID impersonation verification, and mutual
//! HMAC-SHA256 server-identity challenge-response.

use std::io::{Read, Write};

use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Fixed 8-byte preamble for mutual server-identity challenge-response.
pub const AUTH_MAGIC: [u8; 8] = *b"BRTHAUTH";
const SERVER_DOMAIN_SEP: &[u8] = b"berth-vmhost-server-v1";
const CLIENT_DOMAIN_SEP: &[u8] = b"berth-vmhost-client-v1";

#[derive(Debug, Error)]
pub enum PipeAclError {
    #[error("invalid Windows SID '{sid}': {reason}")]
    InvalidSid { sid: String, reason: String },

    #[error("invalid local Named Pipe path '{path}': {reason}")]
    InvalidPipePath { path: String, reason: String },

    #[error("invalid auth key: {0}")]
    InvalidAuthKey(String),

    #[error("authentication handshake failed: {0}")]
    AuthFailed(String),

    #[error("unauthorized pipe client SID '{actual}' (allowed: {allowed:?})")]
    UnauthorizedClient {
        actual: String,
        allowed: Vec<String>,
    },

    #[error("timed out waiting for Named Pipe client connection")]
    AcceptTimeout,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(windows)]
    #[error("Win32 API '{api}' failed with error {code}")]
    Win32 { api: &'static str, code: u32 },
}

/// Strictly validate a Windows SID string (`S-1-<auth>-<sub1>...`) and reject
/// broad/world SIDs (`S-1-1-0`, `S-1-5-11`, `S-1-5-7`, `S-1-5-32-545`) as well as
/// any SDDL injection metacharacters.
pub fn validate_sid_string(sid: &str) -> Result<(), PipeAclError> {
    if sid.len() < 7 || sid.len() > 184 {
        return Err(PipeAclError::InvalidSid {
            sid: sid.to_string(),
            reason: "SID length out of valid bounds".into(),
        });
    }
    if !sid.is_ascii() {
        return Err(PipeAclError::InvalidSid {
            sid: sid.to_string(),
            reason: "SID must be ASCII".into(),
        });
    }
    let parts: Vec<&str> = sid.split('-').collect();
    if parts.len() < 4 || parts.len() > 18 || parts[0] != "S" || parts[1] != "1" {
        return Err(PipeAclError::InvalidSid {
            sid: sid.to_string(),
            reason: "must match S-1-<authority>-<subauthorities...>".into(),
        });
    }
    // Identifier authority (decimal u64 up to 2^48-1)
    let auth: u64 = parts[2].parse().map_err(|_| PipeAclError::InvalidSid {
        sid: sid.to_string(),
        reason: "invalid identifier authority".into(),
    })?;
    if auth >= (1u64 << 48) {
        return Err(PipeAclError::InvalidSid {
            sid: sid.to_string(),
            reason: "identifier authority exceeds 48 bits".into(),
        });
    }
    for sub in &parts[3..] {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PipeAclError::InvalidSid {
                sid: sid.to_string(),
                reason: "sub-authority must be decimal digits only".into(),
            });
        }
        let _: u32 = sub.parse().map_err(|_| PipeAclError::InvalidSid {
            sid: sid.to_string(),
            reason: "sub-authority exceeds u32".into(),
        })?;
    }

    // Reject overly broad principals from ever being accepted as an owner SID.
    if matches!(sid, "S-1-1-0" | "S-1-5-11" | "S-1-5-7" | "S-1-5-32-545") {
        return Err(PipeAclError::InvalidSid {
            sid: sid.to_string(),
            reason: "broad well-known group SID is forbidden as pipe owner".into(),
        });
    }

    Ok(())
}

/// Build the strict Protected DACL SDDL for the Named Pipe:
/// `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})`.
///
/// Zero Everyone (`WD`), zero Authenticated Users (`AU`), zero `WRITE_DAC` for owner.
pub fn build_pipe_sddl(owner_sid: &str) -> Result<String, PipeAclError> {
    validate_sid_string(owner_sid)?;
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})"
    ))
}

/// Build the strict Protected DACL SDDL for the ephemeral per-boot auth key file:
/// `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner_sid})`.
pub fn build_keyfile_sddl(owner_sid: &str) -> Result<String, PipeAclError> {
    validate_sid_string(owner_sid)?;
    Ok(format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner_sid})"))
}

/// Build the default Named Pipe path `\\.\pipe\Berth\<UserSID>`.
pub fn default_pipe_path_for_sid(owner_sid: &str) -> Result<String, PipeAclError> {
    validate_sid_string(owner_sid)?;
    Ok(format!(r"\\.\pipe\Berth\{owner_sid}"))
}

/// Validate that a Named Pipe path is strictly local (`\\.\pipe\...`) and safe.
pub fn validate_local_pipe_path(path: &str) -> Result<(), PipeAclError> {
    let Some(suffix) = path.strip_prefix(r"\\.\pipe\") else {
        return Err(PipeAclError::InvalidPipePath {
            path: path.to_string(),
            reason: r"must start with local prefix \\.\pipe\".into(),
        });
    };
    if suffix.is_empty() || suffix.len() > 200 {
        return Err(PipeAclError::InvalidPipePath {
            path: path.to_string(),
            reason: "pipe name length invalid".into(),
        });
    }
    if suffix.contains("..") || suffix.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(PipeAclError::InvalidPipePath {
            path: path.to_string(),
            reason: "pipe name contains forbidden characters".into(),
        });
    }
    Ok(())
}

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Constant-time byte slice equality comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generate a fresh 32-byte cryptographically random secret key or nonce.
pub fn generate_random_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// Encode bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character hex string into a 32-byte key.
pub fn decode_hex_32(input: &str) -> Result<[u8; 32], PipeAclError> {
    let s = input.trim();
    if s.len() != 64 {
        return Err(PipeAclError::InvalidAuthKey(format!(
            "expected 64 hex chars, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    let (chunks, _) = s.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PipeAclError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PipeAclError::InvalidAuthKey(format!(
            "invalid hex byte 0x{b:02x}"
        ))),
    }
}

fn compute_handshake_mac(
    auth_key: &[u8; 32],
    domain: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(domain.len() + 64);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    hmac_sha256(auth_key, &msg)
}

/// Server side of mutual HMAC-SHA256 server-identity challenge-response:
/// 1. Reads `[AUTH_MAGIC (8) | client_nonce (32)]`
/// 2. Generates fresh `server_nonce (32)`, sends `[server_nonce (32) | server_mac (32)]`
/// 3. Reads `client_mac (32)` and verifies in constant time.
pub fn server_handshake_io<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), PipeAclError> {
    let mut hello = [0u8; 40];
    reader.read_exact(&mut hello)?;
    if hello[..8] != AUTH_MAGIC {
        return Err(PipeAclError::AuthFailed("bad handshake magic".into()));
    }
    let mut client_nonce = [0u8; 32];
    client_nonce.copy_from_slice(&hello[8..40]);

    let server_nonce = generate_random_32();
    let server_mac =
        compute_handshake_mac(auth_key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);

    let mut reply = [0u8; 64];
    reply[..32].copy_from_slice(&server_nonce);
    reply[32..64].copy_from_slice(&server_mac);
    writer.write_all(&reply)?;
    writer.flush()?;

    let mut client_mac = [0u8; 32];
    reader.read_exact(&mut client_mac)?;
    let expected_client_mac =
        compute_handshake_mac(auth_key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
    if !ct_eq(&client_mac, &expected_client_mac) {
        return Err(PipeAclError::AuthFailed(
            "client HMAC verification failed".into(),
        ));
    }
    Ok(())
}

/// Client side of mutual HMAC-SHA256 server-identity challenge-response.
#[cfg(test)]
pub fn client_handshake_io<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), PipeAclError> {
    let client_nonce = generate_random_32();
    let mut hello = [0u8; 40];
    hello[..8].copy_from_slice(&AUTH_MAGIC);
    hello[8..40].copy_from_slice(&client_nonce);
    writer.write_all(&hello)?;
    writer.flush()?;

    let mut reply = [0u8; 64];
    reader.read_exact(&mut reply)?;
    let mut server_nonce = [0u8; 32];
    let mut server_mac = [0u8; 32];
    server_nonce.copy_from_slice(&reply[..32]);
    server_mac.copy_from_slice(&reply[32..64]);

    let expected_server_mac =
        compute_handshake_mac(auth_key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);
    if !ct_eq(&server_mac, &expected_server_mac) {
        return Err(PipeAclError::AuthFailed(
            "server identity HMAC verification failed".into(),
        ));
    }

    let client_mac =
        compute_handshake_mac(auth_key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
    writer.write_all(&client_mac)?;
    writer.flush()?;
    Ok(())
}

#[cfg(windows)]
mod win_imp {
    use super::{
        PipeAclError, build_keyfile_sddl, build_pipe_sddl, encode_hex, server_handshake_io,
        validate_local_pipe_path,
    };
    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const SDDL_REVISION_1: u32 = 1;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_OPERATION_ABORTED: u32 = 995;
    const ERROR_IO_PENDING: u32 = 997;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buffer_size: u32,
            in_buffer_size: u32,
            default_time_out: u32,
            security_attributes: *const SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(pipe: Handle, overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(pipe: Handle) -> i32;
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const SecurityAttributes,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn ReadFile(
            file: Handle,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn FlushFileBuffers(file: Handle) -> i32;
        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
        fn CreateEventW(
            security_attributes: *const SecurityAttributes,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            number_of_bytes_transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: Handle, overlapped: *const Overlapped) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetCurrentProcess() -> Handle;
        fn GetCurrentThread() -> Handle;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ImpersonateNamedPipeClient(pipe: Handle) -> i32;
        fn RevertToSelf() -> i32;
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> i32;
        fn OpenThreadToken(
            thread_handle: Handle,
            desired_access: u32,
            open_as_self: i32,
            token_handle: *mut Handle,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: Handle,
            token_info_class: u32,
            token_info: *mut c_void,
            token_info_len: u32,
            return_len: *mut u32,
        ) -> i32;
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn path_to_wide_nul(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    struct OwnedHandle(Handle);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Owned Win32 kernel handle closed exactly once.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalSd(*mut c_void);

    impl LocalSd {
        fn from_sddl(sddl: &str) -> Result<Self, PipeAclError> {
            let wide = to_wide_nul(sddl);
            let mut sd: *mut c_void = null_mut();
            // SAFETY: Output security descriptor is freed via LocalFree in Drop.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(PipeAclError::Win32 {
                    api: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                    code: unsafe { GetLastError() },
                });
            }
            Ok(Self(sd))
        }

        fn security_attributes(&self) -> SecurityAttributes {
            SecurityAttributes {
                n_length: size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: self.0,
                b_inherit_handle: 0,
            }
        }
    }

    impl Drop for LocalSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// RAII guard guaranteeing `RevertToSelf()` runs immediately after token inspection.
    struct ImpersonationGuard;

    impl Drop for ImpersonationGuard {
        fn drop(&mut self) {
            // SAFETY: Always revert thread impersonation; abort process if RevertToSelf fails.
            let ok = unsafe { RevertToSelf() };
            if ok == 0 {
                std::process::abort();
            }
        }
    }

    fn read_token_user_sid(token: Handle) -> Result<String, PipeAclError> {
        let mut needed: u32 = 0;
        // SAFETY: First call queries required buffer size for TokenUser.
        let _ = unsafe { GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &mut needed) };
        let err = unsafe { GetLastError() };
        if needed == 0 || (err != ERROR_INSUFFICIENT_BUFFER && err != 0) {
            return Err(PipeAclError::Win32 {
                api: "GetTokenInformation(size)",
                code: err,
            });
        }

        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` has length `needed` bytes as requested by GetTokenInformation.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(PipeAclError::Win32 {
                api: "GetTokenInformation(TokenUser)",
                code: unsafe { GetLastError() },
            });
        }

        // SAFETY: `buf` begins with a valid `TOKEN_USER` populated by Windows.
        let sid_ptr = unsafe { (*(buf.as_ptr().cast::<TokenUser>())).user.sid };
        let mut sid_wstr: *mut u16 = null_mut();
        // SAFETY: `sid_ptr` points into `buf` which stays alive for this call.
        let ok = unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_wstr) };
        if ok == 0 || sid_wstr.is_null() {
            return Err(PipeAclError::Win32 {
                api: "ConvertSidToStringSidW",
                code: unsafe { GetLastError() },
            });
        }

        // SAFETY: `sid_wstr` is NUL-terminated UTF-16 allocated via LocalAlloc.
        let sid = unsafe {
            let mut len = 0usize;
            while *sid_wstr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wstr, len));
            LocalFree(sid_wstr.cast::<c_void>());
            s
        };
        Ok(sid)
    }

    /// Return the Windows SID string (`S-1-5-21-...`) of the current process token user.
    pub fn current_process_user_sid() -> Result<String, PipeAclError> {
        let mut token: Handle = null_mut();
        // SAFETY: Queries current process token with TOKEN_QUERY only.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(PipeAclError::Win32 {
                api: "OpenProcessToken",
                code: unsafe { GetLastError() },
            });
        }
        let _guard = OwnedHandle(token);
        read_token_user_sid(token)
    }

    /// Atomically write `bytes` to `path` with a strict Protected DACL
    /// (`D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner_sid})`) via `CREATE_NEW`
    /// temp file + `FlushFileBuffers` + `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`
    /// so there is zero TOCTOU window and no half-written file can be observed.
    pub fn write_protected_file_atomic(
        path: &Path,
        owner_sid: &str,
        bytes: &[u8],
    ) -> Result<(), PipeAclError> {
        let sddl = build_keyfile_sddl(owner_sid)?;
        let sd = LocalSd::from_sddl(&sddl)?;
        let sa = sd.security_attributes();

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("berth-file");
        let nonce = encode_hex(&super::generate_random_32()[..8]);
        let tmp_path =
            path.with_file_name(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));
        let wide_tmp = path_to_wide_nul(&tmp_path);

        // SAFETY: `sa` and `wide_tmp` are valid for CreateFileW; handle closed via OwnedHandle.
        let handle = unsafe {
            CreateFileW(
                wide_tmp.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(PipeAclError::Win32 {
                api: "CreateFileW(protected_tmp)",
                code: unsafe { GetLastError() },
            });
        }

        let write_res = (|| -> Result<(), PipeAclError> {
            let _guard = OwnedHandle(handle);
            let mut offset = 0usize;
            while offset < bytes.len() {
                let chunk = &bytes[offset..];
                let to_write = chunk.len().min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                // SAFETY: Synchronous file handle with valid input slice.
                let ok = unsafe {
                    WriteFile(handle, chunk.as_ptr(), to_write, &mut written, null_mut())
                };
                if ok == 0 || written == 0 {
                    return Err(PipeAclError::Win32 {
                        api: "WriteFile(protected_tmp)",
                        code: unsafe { GetLastError() },
                    });
                }
                offset += written as usize;
            }
            // SAFETY: Flushing newly written regular file (never a Named Pipe).
            if unsafe { FlushFileBuffers(handle) } == 0 {
                return Err(PipeAclError::Win32 {
                    api: "FlushFileBuffers(protected_tmp)",
                    code: unsafe { GetLastError() },
                });
            }
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        let wide_dst = path_to_wide_nul(path);
        // SAFETY: Both paths are valid NUL-terminated UTF-16; handle is closed.
        let moved = unsafe {
            MoveFileExW(
                wide_tmp.as_ptr(),
                wide_dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let code = unsafe { GetLastError() };
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PipeAclError::Win32 {
                api: "MoveFileExW(protected_atomic)",
                code,
            });
        }
        Ok(())
    }

    /// Atomically create/write the ephemeral per-boot 32-byte auth key file with a strict
    /// Protected DACL (`D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner_sid})`) so there is
    /// zero TOCTOU window with permissive inherited ACLs.
    pub fn write_protected_auth_key_file(
        path: &Path,
        owner_sid: &str,
        key: &[u8; 32],
    ) -> Result<(), PipeAclError> {
        let hex = format!("{}\n", encode_hex(key));
        write_protected_file_atomic(path, owner_sid, hex.as_bytes())
    }

    /// Full-duplex overlapped Windows Named Pipe server instance.
    ///
    /// Using `FILE_FLAG_OVERLAPPED` allows concurrent `read_chunk` and `write_all`
    /// from separate threads without hitting the Windows synchronous handle lock.
    pub struct OverlappedPipe {
        handle: Handle,
    }

    // SAFETY: Overlapped Win32 pipe handles support concurrent independent OVERLAPPED
    // operations across threads; closed once in Drop.
    unsafe impl Send for OverlappedPipe {}
    unsafe impl Sync for OverlappedPipe {}

    impl Drop for OverlappedPipe {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: Handle owned exclusively and closed once.
                unsafe {
                    let _ = DisconnectNamedPipe(self.handle);
                    CloseHandle(self.handle);
                }
            }
        }
    }

    impl OverlappedPipe {
        /// Create a hardened Named Pipe server instance with:
        /// - `PIPE_REJECT_REMOTE_CLIENTS` (`0x00000008`)
        /// - `FILE_FLAG_FIRST_PIPE_INSTANCE` when `first_instance == true`
        /// - Strict SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})`
        pub fn create_server_instance(
            pipe_path: &str,
            owner_sid: &str,
            first_instance: bool,
            max_instances: u32,
        ) -> Result<(Self, String), PipeAclError> {
            validate_local_pipe_path(pipe_path)?;
            let sddl = build_pipe_sddl(owner_sid)?;
            let sd = LocalSd::from_sddl(&sddl)?;
            let sa = sd.security_attributes();
            let wide_name = to_wide_nul(pipe_path);

            let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
            if first_instance {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            let pipe_mode =
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

            // SAFETY: Valid CreateNamedPipeW parameters with protected SDDL security descriptor.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    open_mode,
                    pipe_mode,
                    max_instances,
                    65536,
                    65536,
                    0,
                    &sa,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(PipeAclError::Win32 {
                    api: "CreateNamedPipeW",
                    code: unsafe { GetLastError() },
                });
            }
            Ok((Self { handle }, sddl))
        }

        /// Wait for a client to connect, with optional timeout in milliseconds.
        pub fn wait_for_client(&self, timeout_ms: Option<u32>) -> Result<(), PipeAclError> {
            let ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            if ev.0.is_null() {
                return Err(PipeAclError::Win32 {
                    api: "CreateEventW",
                    code: unsafe { GetLastError() },
                });
            }
            let mut ov: Overlapped = unsafe { zeroed() };
            ov.h_event = ev.0;

            // SAFETY: Overlapped ConnectNamedPipe using stack `ov` kept alive until completion/cancel.
            let ok = unsafe { ConnectNamedPipe(self.handle, &mut ov) };
            if ok != 0 {
                return Ok(());
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                return Ok(());
            }
            if err != ERROR_IO_PENDING {
                return Err(PipeAclError::Win32 {
                    api: "ConnectNamedPipe",
                    code: err,
                });
            }

            let wait_res = unsafe { WaitForSingleObject(ev.0, timeout_ms.unwrap_or(INFINITE)) };
            if wait_res == WAIT_TIMEOUT {
                // SAFETY: Cancel pending ConnectNamedPipe and wait for cancellation before `ov` drops!
                unsafe {
                    let _ = CancelIoEx(self.handle, &ov);
                    let mut dummy: u32 = 0;
                    let _ = GetOverlappedResult(self.handle, &mut ov, &mut dummy, 1);
                }
                return Err(PipeAclError::AcceptTimeout);
            }
            if wait_res != WAIT_OBJECT_0 {
                return Err(PipeAclError::Win32 {
                    api: "WaitForSingleObject(ConnectNamedPipe)",
                    code: unsafe { GetLastError() },
                });
            }
            let mut transferred: u32 = 0;
            let res = unsafe { GetOverlappedResult(self.handle, &mut ov, &mut transferred, 1) };
            if res == 0 {
                return Err(PipeAclError::Win32 {
                    api: "GetOverlappedResult(ConnectNamedPipe)",
                    code: unsafe { GetLastError() },
                });
            }
            Ok(())
        }

        /// Impersonate the connected Named Pipe client (compatible with client-side
        /// `SECURITY_IDENTIFICATION`), read `TokenUser` SID, immediately `RevertToSelf`,
        /// and verify the caller SID is in `allowed_sids`.
        pub fn verify_client_sid(&self, allowed_sids: &[&str]) -> Result<String, PipeAclError> {
            // SAFETY: Connected pipe handle; ImpersonationGuard guarantees RevertToSelf.
            let ok = unsafe { ImpersonateNamedPipeClient(self.handle) };
            if ok == 0 {
                return Err(PipeAclError::Win32 {
                    api: "ImpersonateNamedPipeClient",
                    code: unsafe { GetLastError() },
                });
            }

            let caller_sid_res = {
                let _revert_guard = ImpersonationGuard;
                let mut token: Handle = null_mut();
                // OpenAsSelf = TRUE (1) is essential when the client connected with
                // SECURITY_IDENTIFICATION so TOKEN_QUERY checks our server context.
                let tok_ok =
                    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
                if tok_ok == 0 || token.is_null() {
                    Err(PipeAclError::Win32 {
                        api: "OpenThreadToken",
                        code: unsafe { GetLastError() },
                    })
                } else {
                    let _tok_guard = OwnedHandle(token);
                    read_token_user_sid(token)
                }
            }; // `_revert_guard` drops here -> RevertToSelf() executed unconditionally.

            let caller_sid = caller_sid_res?;
            let allowed = allowed_sids
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&caller_sid));
            if !allowed {
                self.disconnect();
                return Err(PipeAclError::UnauthorizedClient {
                    actual: caller_sid,
                    allowed: allowed_sids.iter().map(|s| (*s).to_string()).collect(),
                });
            }
            Ok(caller_sid)
        }

        /// Run the server side of the mutual HMAC-SHA256 challenge-response handshake.
        pub fn server_handshake(&self, auth_key: &[u8; 32]) -> Result<(), PipeAclError> {
            let mut io_adapter = PipeIoAdapter(self);
            let mut writer_adapter = PipeIoAdapter(self);
            server_handshake_io(&mut io_adapter, &mut writer_adapter, auth_key)
        }

        /// Wait for a pending overlapped operation to finish, polling `stop` so
        /// cancellation never races into an unbounded wait and `ov` is always reaped
        /// via `GetOverlappedResult(..., wait=1)` before returning.
        fn wait_overlapped(
            &self,
            ov: &mut Overlapped,
            event: Handle,
            stop: Option<&AtomicBool>,
        ) -> io::Result<u32> {
            if let Some(stop_flag) = stop {
                loop {
                    if stop_flag.load(Ordering::SeqCst) {
                        // SAFETY: Cancel this specific pending overlapped I/O before reaping.
                        unsafe {
                            let _ = CancelIoEx(self.handle, ov);
                        }
                        break;
                    }
                    // SAFETY: `event` is a valid manual-reset event bound to `ov.h_event`.
                    let wait = unsafe { WaitForSingleObject(event, 50) };
                    if wait == WAIT_OBJECT_0 {
                        break;
                    }
                    if wait != WAIT_TIMEOUT {
                        unsafe {
                            let _ = CancelIoEx(self.handle, ov);
                        }
                        break;
                    }
                }
            }
            let mut transferred: u32 = 0;
            // SAFETY: `wait = 1` guarantees the kernel has finished touching `ov` and caller buffer.
            let res = unsafe { GetOverlappedResult(self.handle, ov, &mut transferred, 1) };
            if res == 0 {
                let ov_err = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(ov_err as i32));
            }
            Ok(transferred)
        }

        /// Read a chunk of bytes via overlapped `ReadFile`. Returns `Ok(0)` on peer close.
        pub fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_chunk_cancellable(buf, None)
        }

        /// Read a chunk of bytes via overlapped `ReadFile`, checking `stop` before issuing
        /// I/O and after `ERROR_IO_PENDING` so concurrent teardown cannot race into a hang.
        pub fn read_chunk_cancellable(
            &self,
            buf: &mut [u8],
            stop: Option<&AtomicBool>,
        ) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pipe read cancelled",
                ));
            }
            let ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            if ev.0.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut ov: Overlapped = unsafe { zeroed() };
            ov.h_event = ev.0;

            let len = buf.len().min(u32::MAX as usize) as u32;
            let mut read: u32 = 0;
            // SAFETY: `buf` and `ov` stay pinned until GetOverlappedResult finishes.
            let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), len, &mut read, &mut ov) };
            if ok != 0 {
                return Ok(read as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            }
            if err == ERROR_OPERATION_ABORTED {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pipe read aborted",
                ));
            }
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            match self.wait_overlapped(&mut ov, ev.0, stop) {
                Ok(n) => Ok(n as usize),
                Err(e) => match e.raw_os_error().map(|c| c as u32) {
                    Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => Ok(0),
                    Some(ERROR_OPERATION_ABORTED) => Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "pipe read aborted",
                    )),
                    _ => Err(e),
                },
            }
        }

        /// Write all bytes via overlapped `WriteFile`.
        pub fn write_all(&self, data: &[u8]) -> io::Result<()> {
            self.write_all_cancellable(data, None)
        }

        /// Write all bytes via overlapped `WriteFile`, checking `stop` before each chunk
        /// and cancelling promptly if teardown starts while the pipe buffer is full.
        pub fn write_all_cancellable(
            &self,
            mut data: &[u8],
            stop: Option<&AtomicBool>,
        ) -> io::Result<()> {
            while !data.is_empty() {
                if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "pipe write cancelled",
                    ));
                }
                let ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                if ev.0.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let mut ov: Overlapped = unsafe { zeroed() };
                ov.h_event = ev.0;

                let len = data.len().min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                // SAFETY: `data` and `ov` stay valid until GetOverlappedResult finishes.
                let ok =
                    unsafe { WriteFile(self.handle, data.as_ptr(), len, &mut written, &mut ov) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_OPERATION_ABORTED {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "pipe write aborted",
                        ));
                    }
                    if err != ERROR_IO_PENDING {
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                    written = self.wait_overlapped(&mut ov, ev.0, stop).map_err(|e| {
                        if e.raw_os_error().map(|c| c as u32) == Some(ERROR_OPERATION_ABORTED) {
                            io::Error::new(io::ErrorKind::Interrupted, "pipe write aborted")
                        } else {
                            e
                        }
                    })?;
                }
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Named Pipe WriteFile wrote 0 bytes",
                    ));
                }
                data = &data[written as usize..];
            }
            Ok(())
        }

        /// Bounded wait for the client to finish draining and close the pipe (EOF)
        /// without ever calling blocking, non-cancellable `FlushFileBuffers`.
        pub fn wait_for_peer_close(&self, timeout_ms: u32) {
            let ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            if ev.0.is_null() {
                return;
            }
            let mut ov: Overlapped = unsafe { zeroed() };
            ov.h_event = ev.0;
            let mut byte = [0u8; 1];
            let mut read: u32 = 0;
            // SAFETY: Stack `byte` and `ov` stay alive until GetOverlappedResult finishes.
            let ok = unsafe { ReadFile(self.handle, byte.as_mut_ptr(), 1, &mut read, &mut ov) };
            if ok != 0 {
                return;
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return;
            }
            let wait = unsafe { WaitForSingleObject(ev.0, timeout_ms) };
            if wait != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(self.handle, &ov);
                }
            }
            let mut transferred: u32 = 0;
            unsafe {
                let _ = GetOverlappedResult(self.handle, &mut ov, &mut transferred, 1);
            }
        }

        pub fn cancel_io(&self) {
            // SAFETY: Cancels all pending overlapped operations on this handle safely.
            unsafe {
                let _ = CancelIoEx(self.handle, null());
            }
        }

        pub fn disconnect(&self) {
            // SAFETY: Safe to call on server Named Pipe handle.
            unsafe {
                let _ = DisconnectNamedPipe(self.handle);
            }
        }
    }

    /// Borrowed `std::io::Read` + `std::io::Write` wrapper around `&OverlappedPipe`.
    pub struct PipeIoAdapter<'a>(pub &'a OverlappedPipe);

    impl Read for PipeIoAdapter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_chunk(buf)
        }
    }

    impl Write for PipeIoAdapter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write_all(buf)?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            // OverlappedPipe writes directly to the kernel pipe buffer without
            // userspace buffering; never call blocking `FlushFileBuffers` here.
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use win_imp::{
    OverlappedPipe, PipeIoAdapter, current_process_user_sid, write_protected_auth_key_file,
    write_protected_file_atomic,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sid_validation_and_sddl_builder_are_strict() {
        let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1001";
        assert!(validate_sid_string(user_sid).is_ok());

        let pipe_sddl = build_pipe_sddl(user_sid).unwrap();
        assert_eq!(
            pipe_sddl,
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{user_sid})")
        );
        assert!(!pipe_sddl.contains("WD"));
        assert!(!pipe_sddl.contains("AU"));

        let pipe_path = default_pipe_path_for_sid(user_sid).unwrap();
        assert_eq!(pipe_path, format!(r"\\.\pipe\Berth\{user_sid}"));
        assert!(validate_local_pipe_path(&pipe_path).is_ok());

        // Reject broad SIDs and SDDL injection attempts.
        assert!(validate_sid_string("S-1-1-0").is_err());
        assert!(validate_sid_string("S-1-5-11").is_err());
        assert!(validate_sid_string("S-1-5-7").is_err());
        assert!(validate_sid_string("S-1-5-32-545").is_err());
        assert!(validate_sid_string("S-1-5-21-1-2-3)(A;;GA;;;WD").is_err());
        assert!(validate_sid_string("WD").is_err());

        // Reject remote SMB pipe paths.
        assert!(validate_local_pipe_path(r"\\192.168.1.5\pipe\Berth\test").is_err());
        assert!(validate_local_pipe_path(r"\\.\pipe\Berth\..\escape").is_err());
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn mutual_handshake_succeeds_and_rejects_wrong_key() {
        let key = generate_random_32();
        let hex = encode_hex(&key);
        assert_eq!(decode_hex_32(&hex).unwrap(), key);

        // Simulate client -> server -> client in memory using two threads + pipes via mpsc/cursor?
        // Use a simple lockstep two-step verify with real std::io buffers:
        let client_nonce = generate_random_32();
        let server_nonce = generate_random_32();
        let server_mac =
            compute_handshake_mac(&key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);
        let client_mac =
            compute_handshake_mac(&key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);

        let mut c2s = Vec::new();
        c2s.extend_from_slice(&AUTH_MAGIC);
        c2s.extend_from_slice(&client_nonce);
        c2s.extend_from_slice(&client_mac);

        // Run real server_handshake_io against scripted client bytes? Server generates random
        // server_nonce, so use a real OS pipe pair via two threads with std::net::TcpListener on loopback!
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut s_clone = s.try_clone().unwrap();
            server_handshake_io(&mut s, &mut s_clone, &key)
        });
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        let mut c_clone = c.try_clone().unwrap();
        client_handshake_io(&mut c, &mut c_clone, &key).unwrap();
        srv.join().unwrap().unwrap();

        // Now test wrong key rejected by client (defeats pipe squatter!)
        let wrong_key = generate_random_32();
        let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = std::thread::spawn(move || {
            let (mut s, _) = listener2.accept().unwrap();
            let mut s_clone = s.try_clone().unwrap();
            server_handshake_io(&mut s, &mut s_clone, &wrong_key)
        });
        let mut c2 = std::net::TcpStream::connect(addr2).unwrap();
        let mut c2_clone = c2.try_clone().unwrap();
        assert!(client_handshake_io(&mut c2, &mut c2_clone, &key).is_err());
        drop((c2, c2_clone));
        assert!(srv2.join().unwrap().is_err());

        // Sanity check bad magic rejected
        let mut bad_in = Cursor::new(vec![0u8; 64]);
        let mut out = Vec::new();
        assert!(server_handshake_io(&mut bad_in, &mut out, &key).is_err());
        assert!(ct_eq(&server_mac, &server_mac));
        assert!(!ct_eq(&server_mac, &client_mac));
    }
}
