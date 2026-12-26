//! Unified Windows + WSL2 Hyper-V HCS Micro-VM backend (`HcsBackend`).
//!
//! Speaks the exact Wave-1 `berth-vmhost` wire protocol:
//! - Mutual HMAC-SHA256 challenge-response handshake (`BRTHAUTH` preamble,
//!   `berth-vmhost-server-v1` / `berth-vmhost-client-v1` domain separators).
//! - 4-byte big-endian length-prefixed JSON control frames (`MAX_CONTROL_FRAME_BYTES = 1 MiB`)
//!   covering `Ping`, `Probe`, `EnsureVm`, `OpenHvSocket`, `ShutdownVm`, and `ListVms`.
//! - Local Named Pipe enforcement (`\\.\pipe\...` strictly; remote SMB pipes rejected).
//! - On WSL2: relays raw binary frames via `berth-bridge.exe --pipe <pipe> [--auth-key-file <key>]`.
//! - On Pure Windows: connects directly to the local Named Pipe (zero `unsafe`).

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::vm::backend::{
    AccountVmSpec, HostVmCapabilities, MemoryPolicy, VmBackend, VmError, VmHandle,
    build_verity_kernel_cmdline, ct_eq, decode_hex_32, detect_hcs_mode, detect_wsl2, encode_hex,
    hmac_sha256,
};
use crate::vm::image_store::GenerationManifest;
use crate::vm::transport::GuestTransport;

const BACKEND_NAME: &str = "hcs";

/// Exact 8-byte mutual auth preamble shared with `berth-vmhost` and `berth-bridge`.
pub const HCS_AUTH_MAGIC: [u8; 8] = *b"BRTHAUTH";
const SERVER_DOMAIN_SEP: &[u8] = b"berth-vmhost-server-v1";
const CLIENT_DOMAIN_SEP: &[u8] = b"berth-vmhost-client-v1";

/// Maximum 4-byte BE length-prefixed JSON control frame size (1 MiB).
pub const MAX_HCS_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// Default strict SDDL for HvSocket bind/connect (SYSTEM + Builtin Admins only).
pub const DEFAULT_HCS_HVSOCKET_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Default `berth-vmhost` schema version (`2.2`, minimum for `LinuxKernelDirect`).
pub const HCS_MIN_SCHEMA_VERSION: HcsSchemaVersion = HcsSchemaVersion { major: 2, minor: 2 };

/// Default maximum wait time (in ms) for guest `AF_VSOCK` readiness after `HcsStartComputeSystem`.
pub const DEFAULT_HCS_BOOT_WAIT_TIMEOUT_MS: u32 = 15_000;

/// Minimum RPC timeout (in ms) for heavyweight VM lifecycle calls (`EnsureVm`, `ShutdownVm`).
const MIN_LIFECYCLE_RPC_TIMEOUT_MS: u32 = 30_000;

/// Sleep interval between transient `OpenHvSocket` retries while Linux boots inside HCS.
const HCS_BOOT_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// Execution transport mode selected automatically by [`HcsBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HcsExecutionMode {
    /// Running inside WSL2 Linux; relays to Windows `berth-vmhost` via `berth-bridge.exe`.
    Wsl2Bridge,
    /// Running natively on Windows; connects directly to local `\\.\pipe\...`.
    NativeWindowsPipe,
    /// Non-Windows, non-WSL2 host.
    Unsupported,
}

/// Configuration for [`HcsBackend`].
#[derive(Debug, Clone)]
pub struct HcsConfig {
    pub pipe_path: String,
    pub auth_key_file: Option<PathBuf>,
    pub bridge_exe_path: Option<PathBuf>,
    pub owner: String,
    pub hv_socket_sddl: String,
    pub mode_override: Option<HcsExecutionMode>,
    pub connect_timeout_ms: u32,
    pub boot_wait_timeout_ms: u32,
    pub com1_named_pipe: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Converts a Windows drive path (`C:\Users\Alice` or `D:/Profiles/User`) into
/// its WSL2 `/mnt/<drive>/...` mount path. Rejects UNC, relative, or traversal paths.
pub fn windows_path_to_wsl_mnt(win_path: &str) -> Option<PathBuf> {
    let trimmed = win_path.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b < 0x20) {
        return None;
    }
    let normalized = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = normalized.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let drive = (bytes[0] as char).to_ascii_lowercase();
    let rest = &normalized[2..];
    if !rest.is_empty() && !rest.starts_with('\\') && !rest.starts_with('/') {
        return None;
    }
    let mut out = PathBuf::from(format!("/mnt/{drive}"));
    for component in rest.split(['\\', '/']) {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return None;
        }
        out.push(component);
    }
    Some(out)
}

/// Resolves the real Windows user profile folder on WSL2 using Windows' own
/// `Environment.GetFolderPath('UserProfile')`, converting `<DRIVE>:\...` to
/// `/mnt/<drive>/...`. Cached per process; never guesses `$USER` or hardcodes `C:`.
pub fn resolve_wsl2_windows_profile_mnt() -> Option<PathBuf> {
    if !detect_wsl2() {
        return None;
    }
    static CACHED: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let output = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Environment]::GetFolderPath('UserProfile')",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mnt = windows_path_to_wsl_mnt(&stdout)?;
            mnt.is_dir().then_some(mnt)
        })
        .clone()
}

fn discover_default_hcs_auth_key() -> Option<PathBuf> {
    if let Some(explicit) = non_empty_env("BERTH_VMHOST_AUTH_KEY") {
        return Some(PathBuf::from(explicit));
    }
    if let Some(store_dir) = non_empty_env("BERTH_VM_STORE_DIR") {
        let store_path = PathBuf::from(store_dir);
        if let Some(parent) = store_path.parent() {
            let candidate = parent.join("vmhost.key");
            if candidate.is_file() {
                return Some(candidate);
            }
            if let Some(grandparent) = parent.parent() {
                let candidate = grandparent.join("vmhost.key");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    #[cfg(windows)]
    if let Some(user_profile) = std::env::var_os("USERPROFILE") {
        let base = PathBuf::from(user_profile)
            .join(".local")
            .join("state")
            .join("berth");
        for candidate in [base.join("vm").join("vmhost.key"), base.join("vmhost.key")] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if detect_wsl2()
        && let Some(win_profile) = resolve_wsl2_windows_profile_mnt()
    {
        let base = win_profile.join(".local").join("state").join("berth");
        for candidate in [base.join("vm").join("vmhost.key"), base.join("vmhost.key")] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

impl Default for HcsConfig {
    fn default() -> Self {
        let pipe_path =
            non_empty_env("BERTH_VMHOST_PIPE").unwrap_or_else(|| r"\\.\pipe\Berth\vmhost".into());
        Self {
            pipe_path,
            auth_key_file: discover_default_hcs_auth_key(),
            bridge_exe_path: None,
            owner: "berth-vmhost".to_string(),
            hv_socket_sddl: DEFAULT_HCS_HVSOCKET_SDDL.to_string(),
            mode_override: None,
            connect_timeout_ms: 5_000,
            boot_wait_timeout_ms: DEFAULT_HCS_BOOT_WAIT_TIMEOUT_MS,
            com1_named_pipe: non_empty_env("BERTH_VMHOST_COM1_PIPE"),
        }
    }
}

/// HCS Schema version `{ "Major": 2, "Minor": 2 }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsSchemaVersion {
    pub major: u32,
    pub minor: u32,
}

/// SCSI VHDX disk attachment matching `berth_vmhost::hcs_ffi::ScsiVhdxAttachment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcsScsiVhdxAttachment {
    pub lun: u8,
    pub path: String,
    pub read_only: bool,
}

/// Exact wire struct matching `berth_vmhost::hcs_ffi::LinuxKernelDirectVmSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcsLinuxKernelDirectVmSpec {
    pub owner: String,
    pub schema_version: HcsSchemaVersion,
    pub kernel_file_path: String,
    pub init_rd_path: Option<String>,
    pub kernel_cmd_line: String,
    pub processor_count: u32,
    pub memory_mb: u64,
    pub allow_overcommit: bool,
    pub scsi_attachments: Vec<HcsScsiVhdxAttachment>,
    pub hv_socket_system_id: Option<String>,
    pub vsock_ports: Vec<u32>,
    pub hv_socket_sddl: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub com1_named_pipe: Option<String>,
}

/// Probe report matching `berth_vmhost::hcs_ffi::HcsProbeReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcsProbeReport {
    pub platform: String,
    pub vmcompute_service_state: String,
    pub computecore_dll_loaded: bool,
    pub verified_exports: Vec<String>,
    pub supported_schema_versions: Vec<HcsSchemaVersion>,
    pub max_schema_version: Option<HcsSchemaVersion>,
    pub meets_min_schema_2_2: bool,
    pub linux_kernel_direct_capable: bool,
    pub active_compute_systems_count: Option<usize>,
    pub enumerate_error: Option<String>,
    pub raw_service_properties: Option<serde_json::Value>,
    pub error: Option<String>,
}

/// Summary matching `berth_vmhost::hcs_ffi::HcsComputeSystemInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcsComputeSystemInfo {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "SystemType", default)]
    pub system_type: String,
    #[serde(rename = "Owner", default)]
    pub owner: String,
    #[serde(rename = "State", default)]
    pub state: String,
    #[serde(rename = "RuntimeId", default)]
    pub runtime_id: Option<String>,
}

/// Metadata matching `berth_vmhost::ManagedVmMetadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcsManagedVmMetadata {
    pub vm_id: String,
    pub runtime_id: String,
    pub state: String,
    pub allowed_ports: BTreeSet<u32>,
    #[serde(default)]
    pub spec_digest: String,
}

/// Exact Wave-1 `berth-vmhost` Named Pipe control requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HcsControlRequest {
    Probe,
    Ping {
        #[serde(default)]
        nonce: String,
    },
    EnsureVm {
        vm_id: String,
        spec: Box<HcsLinuxKernelDirectVmSpec>,
    },
    OpenHvSocket {
        vm_id: String,
        port: u32,
    },
    ShutdownVm {
        vm_id: String,
        #[serde(default)]
        force: bool,
    },
    ListVms,
}

/// Exact Wave-1 `berth-vmhost` Named Pipe control responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HcsControlResponse {
    Probe {
        report: HcsProbeReport,
    },
    Pong {
        nonce: String,
        owner_sid: String,
        caller_sid: String,
        pipe: String,
        #[serde(default)]
        auth_verified: bool,
    },
    VmReady {
        vm_id: String,
        runtime_id: String,
        state: String,
        allowed_ports: Vec<u32>,
    },
    StreamReady {
        vm_id: String,
        runtime_id: String,
        port: u32,
        service_guid: String,
    },
    VmStopped {
        vm_id: String,
    },
    VmList {
        managed: Vec<HcsManagedVmMetadata>,
        hcs_systems: Vec<HcsComputeSystemInfo>,
    },
    Error {
        message: String,
    },
}

/// Strictly validates local Windows Named Pipe paths (`\\.\pipe\...`).
/// Rejects remote SMB pipe paths (`\\server\pipe\...`) to prevent NTLM leaks.
pub fn validate_local_pipe_path(path: &str) -> Result<(), VmError> {
    let Some(suffix) = path.strip_prefix(r"\\.\pipe\") else {
        return Err(VmError::InvalidConfig(format!(
            "invalid Named Pipe path '{path}': must start with \\\\.\\pipe\\ (remote SMB pipes are forbidden)"
        )));
    };
    if suffix.is_empty() || suffix.len() > 200 {
        return Err(VmError::InvalidConfig(format!(
            "invalid Named Pipe path '{path}': pipe name length must be 1..=200"
        )));
    }
    if suffix.contains("..") || suffix.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(VmError::InvalidConfig(format!(
            "invalid Named Pipe path '{path}': pipe name contains forbidden characters"
        )));
    }
    Ok(())
}

/// Converts a WSL2 `/mnt/<drive>/...` path into a Windows `<DRIVE>:\...` path.
/// Already-Windows paths (`C:\...`) are returned verbatim.
pub fn to_windows_path(path: &Path) -> Result<String, VmError> {
    let raw = path.to_string_lossy();
    if raw.len() >= 3 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' {
        return Ok(raw.replace('/', "\\"));
    }
    if let Some(rest) = raw.strip_prefix("/mnt/") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b'/' {
            let drive = (bytes[0] as char).to_ascii_uppercase();
            let tail = rest[2..].replace('/', "\\");
            return Ok(format!("{drive}:\\{tail}"));
        }
        if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
            let drive = (bytes[0] as char).to_ascii_uppercase();
            return Ok(format!("{drive}:\\"));
        }
    }
    Err(VmError::InvalidConfig(format!(
        "path '{}' is neither a Windows drive path nor a WSL2 /mnt/<drive>/... path",
        path.display()
    )))
}

/// Summary of applying & verifying read-only Windows VHDX ACLs via `berth-vmhost.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhdxAclReport {
    pub vhdx_acls_applied: bool,
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Returns all declared `.vhdx` disk paths (`base_layer.vhdx_filename`,
/// `agents_layer.vhdx_filename`) inside `gen_dir`.
pub fn collect_manifest_vhdx_paths(gen_dir: &Path, manifest: &GenerationManifest) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(ref f) = manifest.base_layer.vhdx_filename {
        paths.push(gen_dir.join(f));
    }
    if let Some(ref f) = manifest.agents_layer.vhdx_filename {
        paths.push(gen_dir.join(f));
    }
    paths
}

/// Applies and verifies strict read-only Windows DACLs on all `.vhdx` files in a
/// published generation directory when running on Windows or WSL2.
///
/// - On non-Windows / non-WSL2 hosts (`HcsExecutionMode::Unsupported`) or when the
///   manifest declares no `.vhdx` files, returns `vhdx_acls_applied: false` with no warning.
/// - When `vmhost_bin` is missing on Windows/WSL2, returns `vhdx_acls_applied: false`
///   with an actionable remediation warning.
/// - When `vmhost_bin` IS present, invokes
///   `berth-vmhost.exe --apply-disk-acl --path <WIN_PATH> --read-only` (with `Stdin::null()`)
///   for every `.vhdx` file and fails closed on any non-zero exit or non-compliant audit!
pub fn apply_hcs_vhdx_ro_acls(
    gen_dir: &Path,
    manifest: &GenerationManifest,
    vmhost_bin: Option<&Path>,
    mode: HcsExecutionMode,
) -> Result<VhdxAclReport, VmError> {
    let vhdx_paths = collect_manifest_vhdx_paths(gen_dir, manifest);
    if mode == HcsExecutionMode::Unsupported || vhdx_paths.is_empty() {
        return Ok(VhdxAclReport {
            vhdx_acls_applied: false,
            files: Vec::new(),
            warning: None,
        });
    }

    let Some(exe) = vmhost_bin else {
        return Ok(VhdxAclReport {
            vhdx_acls_applied: false,
            files: vhdx_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            warning: Some(
                "berth-vmhost.exe not found in PATH, executable dir, <state_dir>/vm/bin, or <win_profile>/.local/bin; Windows read-only VHDX ACLs were NOT applied. Install berth-vmhost.exe and re-run `berth vm init` before launching HCS Micro-VMs."
                    .to_string(),
            ),
        });
    };

    let mut applied_files = Vec::with_capacity(vhdx_paths.len());
    for vhdx_path in &vhdx_paths {
        let win_path = to_windows_path(vhdx_path)?;
        let output = Command::new(exe)
            .args(["--apply-disk-acl", "--path", &win_path, "--read-only"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "failed to invoke '{}' --apply-disk-acl for '{}': {e}",
                    exe.display(),
                    win_path
                ),
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "`{} --apply-disk-acl --path {win_path} --read-only` failed ({}): {} {}",
                    exe.display(),
                    output.status,
                    stderr.trim(),
                    stdout.trim()
                ),
            });
        }
        let val: serde_json::Value = serde_json::from_str(stdout.trim()).map_err(|e| {
            VmError::VerificationFailed(format!(
                "berth-vmhost returned malformed ACL audit JSON for '{win_path}': {e} (output: {})",
                stdout.trim()
            ))
        })?;
        let ok_flag = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let compliant_flag = val
            .get("acl_compliant")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !ok_flag || !compliant_flag {
            return Err(VmError::VerificationFailed(format!(
                "berth-vmhost did not confirm compliant read-only ACL for '{win_path}': {}",
                stdout.trim()
            )));
        }
        applied_files.push(win_path);
    }

    Ok(VhdxAclReport {
        vhdx_acls_applied: true,
        files: applied_files,
        warning: None,
    })
}

/// Builds a validated `berth-vmhost` [`HcsLinuxKernelDirectVmSpec`] from [`AccountVmSpec`].
pub fn build_hcs_vm_spec(
    spec: &AccountVmSpec,
    owner: &str,
    hv_socket_sddl: &str,
) -> Result<HcsLinuxKernelDirectVmSpec, VmError> {
    spec.validate()?;

    let kernel_file_path = to_windows_path(&spec.layers.kernel_path)?;
    let init_rd_path = match spec.layers.initrd_path.as_ref() {
        Some(p) => Some(to_windows_path(p)?),
        None => None,
    };

    let mut scsi_attachments = vec![
        HcsScsiVhdxAttachment {
            lun: 0,
            path: to_windows_path(&spec.layers.base_layer_path)?,
            read_only: !spec.layers.base_writable,
        },
        HcsScsiVhdxAttachment {
            lun: 1,
            path: to_windows_path(&spec.layers.agents_layer_path)?,
            read_only: true,
        },
        HcsScsiVhdxAttachment {
            lun: 2,
            path: to_windows_path(&spec.layers.home_disk_path)?,
            read_only: false,
        },
    ];

    let mut next_lun = 3u8;
    if let Some(ref verity) = spec.layers.base_verity_path {
        scsi_attachments.push(HcsScsiVhdxAttachment {
            lun: next_lun,
            path: to_windows_path(verity)?,
            read_only: true,
        });
        next_lun += 1;
    }
    if let Some(ref verity) = spec.layers.agents_verity_path {
        scsi_attachments.push(HcsScsiVhdxAttachment {
            lun: next_lun,
            path: to_windows_path(verity)?,
            read_only: true,
        });
    }

    let default_cmdline = match (
        spec.layers.effective_base_fs_format(),
        spec.layers.base_writable,
    ) {
        ("ext4", true) => "console=hvc0 quiet root=/dev/sda rootfstype=ext4 rw",
        ("ext4", false) => "console=hvc0 quiet root=/dev/sda rootfstype=ext4 ro",
        _ => "console=hvc0 quiet root=/dev/sda rootfstype=erofs ro init=/sbin/init",
    };
    let kernel_cmd_line = build_verity_kernel_cmdline(&spec.layers, default_cmdline);

    Ok(HcsLinuxKernelDirectVmSpec {
        owner: owner.trim().to_string(),
        schema_version: HCS_MIN_SCHEMA_VERSION,
        kernel_file_path,
        init_rd_path,
        kernel_cmd_line,
        processor_count: spec.memory.vcpu_count,
        memory_mb: spec.memory.initial_mib,
        allow_overcommit: spec.memory.balloon_enabled,
        scsi_attachments,
        hv_socket_system_id: None,
        vsock_ports: spec.all_vsock_ports(),
        hv_socket_sddl: hv_socket_sddl.trim().to_string(),
        com1_named_pipe: None,
    })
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

/// Loads a 64-hex-char (32-byte) mutual-auth key file from disk.
pub fn load_hcs_auth_key(path: &Path) -> Result<[u8; 32], VmError> {
    let raw = std::fs::read_to_string(path)?;
    decode_hex_32(&raw)
}

/// Client side of the Wave-1 mutual HMAC-SHA256 challenge-response handshake.
pub fn hcs_client_handshake<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), VmError> {
    let mut client_nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut client_nonce);

    let mut hello = [0u8; 40];
    hello[..8].copy_from_slice(&HCS_AUTH_MAGIC);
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
        return Err(VmError::AuthFailed(
            "berth-vmhost server HMAC mismatch (possible pipe squatting)".into(),
        ));
    }

    let client_mac =
        compute_handshake_mac(auth_key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
    writer.write_all(&client_mac)?;
    writer.flush()?;
    Ok(())
}

/// Server side of the Wave-1 mutual HMAC-SHA256 handshake (used for codec roundtrip tests).
pub fn hcs_server_handshake<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), VmError> {
    let mut hello = [0u8; 40];
    reader.read_exact(&mut hello)?;
    if hello[..8] != HCS_AUTH_MAGIC {
        return Err(VmError::AuthFailed(
            "invalid BRTHAUTH handshake magic".into(),
        ));
    }
    let mut client_nonce = [0u8; 32];
    client_nonce.copy_from_slice(&hello[8..40]);

    let mut server_nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut server_nonce);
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
        return Err(VmError::AuthFailed(
            "client HMAC verification failed".into(),
        ));
    }
    Ok(())
}

/// Writes a 4-byte big-endian length-prefixed JSON control frame matching `berth-vmhost`.
pub fn write_hcs_control_frame<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), VmError> {
    let payload = serde_json::to_vec(msg).map_err(|e| VmError::Backend {
        backend: BACKEND_NAME,
        message: format!("serialize HCS control request: {e}"),
    })?;
    if payload.is_empty() || payload.len() > MAX_HCS_CONTROL_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "HCS control frame size {} outside 1..={}",
                payload.len(),
                MAX_HCS_CONTROL_FRAME_BYTES
            ),
        });
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a 4-byte big-endian length-prefixed JSON control frame matching `berth-vmhost`.
pub fn read_hcs_control_frame<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<Option<T>, VmError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_HCS_CONTROL_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "invalid HCS control frame length {len} (max {MAX_HCS_CONTROL_FRAME_BYTES})"
            ),
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload).map_err(|e| VmError::Backend {
        backend: BACKEND_NAME,
        message: format!("decode HCS control JSON frame: {e}"),
    })?;
    Ok(Some(decoded))
}

/// Async client side of the Wave-1 mutual HMAC-SHA256 challenge-response handshake.
pub async fn hcs_client_handshake_async<R, W>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), VmError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut client_nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut client_nonce);

    let mut hello = [0u8; 40];
    hello[..8].copy_from_slice(&HCS_AUTH_MAGIC);
    hello[8..40].copy_from_slice(&client_nonce);
    writer.write_all(&hello).await?;
    writer.flush().await?;

    let mut reply = [0u8; 64];
    reader.read_exact(&mut reply).await?;
    let mut server_nonce = [0u8; 32];
    let mut server_mac = [0u8; 32];
    server_nonce.copy_from_slice(&reply[..32]);
    server_mac.copy_from_slice(&reply[32..64]);

    let expected_server_mac =
        compute_handshake_mac(auth_key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);
    if !ct_eq(&server_mac, &expected_server_mac) {
        return Err(VmError::AuthFailed(
            "berth-vmhost server HMAC mismatch (possible pipe squatting)".into(),
        ));
    }

    let client_mac =
        compute_handshake_mac(auth_key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
    writer.write_all(&client_mac).await?;
    writer.flush().await?;
    Ok(())
}

/// Async server side of the Wave-1 mutual HMAC-SHA256 handshake (for async transport tests).
pub async fn hcs_server_handshake_async<R, W>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), VmError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut hello = [0u8; 40];
    reader.read_exact(&mut hello).await?;
    if hello[..8] != HCS_AUTH_MAGIC {
        return Err(VmError::AuthFailed(
            "invalid BRTHAUTH handshake magic".into(),
        ));
    }
    let mut client_nonce = [0u8; 32];
    client_nonce.copy_from_slice(&hello[8..40]);

    let mut server_nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut server_nonce);
    let server_mac =
        compute_handshake_mac(auth_key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);

    let mut reply = [0u8; 64];
    reply[..32].copy_from_slice(&server_nonce);
    reply[32..64].copy_from_slice(&server_mac);
    writer.write_all(&reply).await?;
    writer.flush().await?;

    let mut client_mac = [0u8; 32];
    reader.read_exact(&mut client_mac).await?;
    let expected_client_mac =
        compute_handshake_mac(auth_key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
    if !ct_eq(&client_mac, &expected_client_mac) {
        return Err(VmError::AuthFailed(
            "client HMAC verification failed".into(),
        ));
    }
    Ok(())
}

/// Writes a 4-byte big-endian length-prefixed JSON control frame asynchronously.
pub async fn write_hcs_control_frame_async<W, T>(writer: &mut W, msg: &T) -> Result<(), VmError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg).map_err(|e| VmError::Backend {
        backend: BACKEND_NAME,
        message: format!("serialize HCS control request: {e}"),
    })?;
    if payload.is_empty() || payload.len() > MAX_HCS_CONTROL_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "HCS control frame size {} outside 1..={}",
                payload.len(),
                MAX_HCS_CONTROL_FRAME_BYTES
            ),
        });
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a 4-byte big-endian length-prefixed JSON control frame asynchronously.
pub async fn read_hcs_control_frame_async<R, T>(reader: &mut R) -> Result<Option<T>, VmError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_HCS_CONTROL_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "invalid HCS control frame length {len} (max {MAX_HCS_CONTROL_FRAME_BYTES})"
            ),
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let decoded = serde_json::from_slice(&payload).map_err(|e| VmError::Backend {
        backend: BACKEND_NAME,
        message: format!("decode HCS control JSON frame: {e}"),
    })?;
    Ok(Some(decoded))
}

/// RAII child supervisor ensuring `berth-bridge.exe` is always killed and reaped
/// on errors, timeouts, or early drop so zombie bridge processes can never leak.
struct BridgeChildGuard {
    child: Option<Child>,
}

impl BridgeChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take_stdin(&mut self) -> Result<ChildStdin, VmError> {
        self.child
            .as_mut()
            .and_then(|c| c.stdin.take())
            .ok_or_else(|| VmError::Backend {
                backend: BACKEND_NAME,
                message: "berth-bridge.exe stdin unavailable".into(),
            })
    }

    fn take_stdout(&mut self) -> Result<ChildStdout, VmError> {
        self.child
            .as_mut()
            .and_then(|c| c.stdout.take())
            .ok_or_else(|| VmError::Backend {
                backend: BACKEND_NAME,
                message: "berth-bridge.exe stdout unavailable".into(),
            })
    }

    fn finish_graceful(&mut self, wait_budget: Duration) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let deadline = Instant::now() + wait_budget;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for BridgeChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

#[cfg(windows)]
async fn open_windows_named_pipe(
    pipe_path: &str,
    timeout: Duration,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, VmError> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = Instant::now() + timeout;
    loop {
        match ClientOptions::new().open(pipe_path) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if Instant::now() >= deadline {
                    return Err(VmError::Timeout(format!(
                        "timed out opening Windows Named Pipe '{pipe_path}' after {timeout:?} (pipe busy)"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

#[cfg(windows)]
fn block_on_tokio_handle<F, T>(rt_handle: &tokio::runtime::Handle, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if rt_handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
        tokio::task::block_in_place(|| rt_handle.block_on(fut))
    } else {
        rt_handle.block_on(fut)
    }
}

/// Unified Windows + WSL2 Hyper-V HCS Micro-VM backend.
pub struct HcsBackend {
    config: HcsConfig,
    handles: Mutex<HashMap<String, VmHandle>>,
}

impl HcsBackend {
    pub fn new(config: HcsConfig) -> Self {
        Self {
            config,
            handles: Mutex::new(HashMap::new()),
        }
    }

    pub fn execution_mode(&self) -> HcsExecutionMode {
        self.config.mode_override.unwrap_or_else(detect_hcs_mode)
    }

    fn resolve_bridge_exe(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.config.bridge_exe_path {
            return p.is_file().then(|| p.clone());
        }
        which::which("berth-bridge.exe").ok()
    }

    fn resolve_vmhost_exe(&self) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(bridge) = self.resolve_bridge_exe()
            && let Some(dir) = bridge.parent()
        {
            dirs.push(dir.to_path_buf());
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            dirs.push(dir.to_path_buf());
        }
        #[cfg(windows)]
        if let Some(user_profile) = std::env::var_os("USERPROFILE") {
            let profile = PathBuf::from(user_profile);
            dirs.push(profile.join(".local").join("bin"));
            dirs.push(
                profile
                    .join(".local")
                    .join("state")
                    .join("berth")
                    .join("vm")
                    .join("bin"),
            );
        }
        if crate::vm::backend::detect_wsl2()
            && let Some(win_profile) = resolve_wsl2_windows_profile_mnt()
        {
            dirs.push(win_profile.join(".local").join("bin"));
            dirs.push(
                win_profile
                    .join(".local")
                    .join("state")
                    .join("berth")
                    .join("vm")
                    .join("bin"),
            );
        }
        if let Some(home) = std::env::var_os("HOME") {
            let home_dir = PathBuf::from(home);
            dirs.push(
                home_dir
                    .join(".local")
                    .join("state")
                    .join("berth")
                    .join("vm")
                    .join("bin"),
            );
        }
        for dir in dirs {
            let candidate = dir.join("berth-vmhost.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        which::which("berth-vmhost.exe").ok()
    }

    /// Applies compliant Windows RW disk ACLs to a disposable per-VM `root-rw.vhdx`
    /// clone before submitting `EnsureVm` to `berth-vmhost.exe`.
    fn apply_writable_vhdx_acl(&self, disk_path: &Path) -> Result<(), VmError> {
        if self.execution_mode() == HcsExecutionMode::Unsupported || !disk_path.is_file() {
            return Ok(());
        }
        let vmhost = self
            .resolve_vmhost_exe()
            .ok_or_else(|| VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: format!(
                    "berth-vmhost.exe not found; cannot apply writable ACL to '{}'",
                    disk_path.display()
                ),
            })?;
        let win_path = to_windows_path(disk_path)?;
        let out = Command::new(&vmhost)
            .args(["--apply-disk-acl", "--path", &win_path])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("failed to invoke `{}` --apply-disk-acl: {e}", vmhost.display()),
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "`{} --apply-disk-acl --path {win_path}` failed ({}): {} {}",
                    vmhost.display(),
                    out.status,
                    stderr.trim(),
                    stdout.trim()
                ),
            });
        }
        let val: serde_json::Value = serde_json::from_str(stdout.trim()).map_err(|e| {
            VmError::VerificationFailed(format!(
                "berth-vmhost returned malformed writable ACL audit JSON for '{win_path}': {e} (output: {})",
                stdout.trim()
            ))
        })?;
        let ok_flag = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let compliant_flag = val
            .get("acl_compliant")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !ok_flag || !compliant_flag {
            return Err(VmError::VerificationFailed(format!(
                "berth-vmhost did not confirm compliant writable ACL for '{win_path}': {}",
                stdout.trim()
            )));
        }
        Ok(())
    }

    /// Builds the exact command-line invocation for `berth-bridge.exe` in WSL2 mode.
    pub fn build_wsl2_bridge_args(&self) -> Result<Vec<String>, VmError> {
        validate_local_pipe_path(&self.config.pipe_path)?;
        let mut args = vec![
            "--pipe".to_string(),
            self.config.pipe_path.clone(),
            "--timeout-ms".to_string(),
            self.config.connect_timeout_ms.to_string(),
        ];
        if let Some(ref key_path) = self.config.auth_key_file {
            args.push("--auth-key-file".to_string());
            args.push(to_windows_path(key_path)?);
        }
        Ok(args)
    }

    fn rpc_timeout(&self) -> Duration {
        Duration::from_millis(u64::from(self.config.connect_timeout_ms.max(10)))
    }

    fn rpc_timeout_for(&self, request: &HcsControlRequest) -> Duration {
        let ms = match request {
            HcsControlRequest::EnsureVm { .. } | HcsControlRequest::ShutdownVm { .. } => {
                self.config.connect_timeout_ms.max(MIN_LIFECYCLE_RPC_TIMEOUT_MS)
            }
            _ => self.config.connect_timeout_ms.max(10),
        };
        Duration::from_millis(u64::from(ms))
    }

    fn is_transient_hvsocket_boot_error(message: &str) -> bool {
        let lower = message.to_ascii_lowercase();
        lower.contains("af_hyperv connect") || lower.contains("not ready")
    }

    fn spawn_wsl2_bridge(&self) -> Result<BridgeChildGuard, VmError> {
        let exe = self
            .resolve_bridge_exe()
            .ok_or_else(|| VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "berth-bridge.exe not found in PATH or HcsConfig::bridge_exe_path".into(),
            })?;
        let args = self.build_wsl2_bridge_args()?;
        let child = Command::new(&exe)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("spawn {}: {e}", exe.display()),
            })?;
        Ok(BridgeChildGuard::new(child))
    }

    /// Sends one synchronous control RPC (`Ping`, `Probe`, `EnsureVm`, `ShutdownVm`, `ListVms`)
    /// to `berth-vmhost` using either `berth-bridge.exe` (WSL2) or direct local Named Pipe (Windows).
    pub fn send_control_rpc(
        &self,
        request: &HcsControlRequest,
    ) -> Result<HcsControlResponse, VmError> {
        validate_local_pipe_path(&self.config.pipe_path)?;
        let rpc_timeout = self.rpc_timeout_for(request);
        match self.execution_mode() {
            HcsExecutionMode::Wsl2Bridge => {
                let mut guard = self.spawn_wsl2_bridge()?;
                let mut stdin = guard.take_stdin()?;
                let mut stdout = guard.take_stdout()?;
                let req_owned = request.clone();

                let (tx, rx) =
                    std::sync::mpsc::channel::<Result<Option<HcsControlResponse>, VmError>>();
                std::thread::spawn(move || {
                    let res = (|| {
                        write_hcs_control_frame(&mut stdin, &req_owned)?;
                        let resp: Option<HcsControlResponse> = read_hcs_control_frame(&mut stdout)?;
                        drop(stdin);
                        Ok(resp)
                    })();
                    let _ = tx.send(res);
                });

                let resp = match rx.recv_timeout(rpc_timeout) {
                    Ok(Ok(resp)) => {
                        guard.finish_graceful(Duration::from_millis(250));
                        resp
                    }
                    Ok(Err(err)) => {
                        guard.kill_and_reap();
                        return Err(err);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        guard.kill_and_reap();
                        return Err(VmError::Timeout(format!(
                            "berth-bridge.exe control RPC timed out after {rpc_timeout:?}"
                        )));
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        guard.kill_and_reap();
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: "berth-bridge.exe RPC worker terminated unexpectedly".into(),
                        });
                    }
                };
                resp.ok_or_else(|| VmError::Backend {
                    backend: BACKEND_NAME,
                    message: "berth-vmhost closed connection before replying".into(),
                })
            }
            HcsExecutionMode::NativeWindowsPipe => {
                #[cfg(windows)]
                {
                    let pipe_path = self.config.pipe_path.clone();
                    let auth_key = match self.config.auth_key_file.as_ref() {
                        Some(p) => Some(load_hcs_auth_key(p)?),
                        None => None,
                    };
                    let req_owned = request.clone();
                    let rpc_fut = async move {
                        let pipe = open_windows_named_pipe(&pipe_path, rpc_timeout).await?;
                        let (mut pipe_rd, mut pipe_wr) = tokio::io::split(pipe);
                        tokio::time::timeout(rpc_timeout, async {
                            if let Some(ref key) = auth_key {
                                hcs_client_handshake_async(&mut pipe_rd, &mut pipe_wr, key).await?;
                            }
                            write_hcs_control_frame_async(&mut pipe_wr, &req_owned).await?;
                            let resp: Option<HcsControlResponse> =
                                read_hcs_control_frame_async(&mut pipe_rd).await?;
                            resp.ok_or_else(|| VmError::Backend {
                                backend: BACKEND_NAME,
                                message: "berth-vmhost closed Named Pipe before replying".into(),
                            })
                        })
                        .await
                        .map_err(|_| {
                            VmError::Timeout(format!(
                                "Windows Named Pipe control RPC timed out after {rpc_timeout:?}"
                            ))
                        })?
                    };

                    if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
                        block_on_tokio_handle(&rt_handle, rpc_fut)
                    } else {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(rpc_fut)
                    }
                }
                #[cfg(not(windows))]
                {
                    Err(VmError::HostUnsupported {
                        backend: BACKEND_NAME,
                        reason: "NativeWindowsPipe mode is only available on Windows hosts".into(),
                    })
                }
            }
            HcsExecutionMode::Unsupported => Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "HcsBackend requires Windows or WSL2 Linux".into(),
            }),
        }
    }

    /// Generates a fresh 16-byte random hex nonce for `HcsControlRequest::Ping`.
    pub fn random_ping_nonce() -> String {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        encode_hex(&bytes)
    }
}

impl VmBackend for HcsBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn probe_host(&self) -> HostVmCapabilities {
        let mode = self.execution_mode();
        let mut details = Vec::new();
        let mut remediation = Vec::new();

        if let Err(err) = validate_local_pipe_path(&self.config.pipe_path) {
            remediation.push(err.to_string());
        }

        match mode {
            HcsExecutionMode::Unsupported => HostVmCapabilities {
                backend_name: BACKEND_NAME,
                available: false,
                platform: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                kvm_available: false,
                hcs_available: false,
                apple_vz_available: false,
                is_wsl2: false,
                details: vec!["HCS backend is only supported on Windows or WSL2".into()],
                remediation: Some(
                    "Use FirecrackerBackend on native Linux or AppleVzBackend on macOS.".into(),
                ),
            },
            HcsExecutionMode::Wsl2Bridge => {
                details.push("WSL2 host detected; using berth-bridge.exe interop".into());
                let bridge = self.resolve_bridge_exe();
                let bridge_ok = bridge.is_some();
                if let Some(ref p) = bridge {
                    details.push(format!("berth-bridge.exe found: {}", p.display()));
                } else {
                    let msg = "berth-bridge.exe not found in PATH".to_string();
                    details.push(msg.clone());
                    remediation.push(msg);
                }

                let mut hcs_ok = false;
                if bridge_ok && remediation.is_empty() {
                    match self.send_control_rpc(&HcsControlRequest::Probe) {
                        Ok(HcsControlResponse::Probe { report }) => {
                            hcs_ok = report.linux_kernel_direct_capable;
                            details.push(format!(
                                "vmcompute={}, linux_kernel_direct_capable={}",
                                report.vmcompute_service_state, report.linux_kernel_direct_capable
                            ));
                            if !hcs_ok {
                                remediation.push(report.error.unwrap_or_else(|| {
                                    "Hyper-V HCS LinuxKernelDirect (schema >= 2.2) unavailable"
                                        .into()
                                }));
                            }
                        }
                        Ok(HcsControlResponse::Error { message }) => {
                            remediation.push(format!("berth-vmhost error: {message}"));
                        }
                        Ok(other) => {
                            remediation.push(format!("unexpected probe response: {other:?}"));
                        }
                        Err(err) => {
                            remediation.push(format!("berth-vmhost probe failed: {err}"));
                        }
                    }
                }

                HostVmCapabilities {
                    backend_name: BACKEND_NAME,
                    available: bridge_ok && hcs_ok && remediation.is_empty(),
                    platform: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    kvm_available: false,
                    hcs_available: hcs_ok,
                    apple_vz_available: false,
                    is_wsl2: true,
                    details,
                    remediation: if remediation.is_empty() {
                        None
                    } else {
                        Some(remediation.join("; "))
                    },
                }
            }
            HcsExecutionMode::NativeWindowsPipe => {
                details.push(format!(
                    "Pure Windows host detected; connecting directly to {}",
                    self.config.pipe_path
                ));
                let mut hcs_ok = false;
                if remediation.is_empty() {
                    match self.send_control_rpc(&HcsControlRequest::Probe) {
                        Ok(HcsControlResponse::Probe { report }) => {
                            hcs_ok = report.linux_kernel_direct_capable;
                            details.push(format!(
                                "vmcompute={}, linux_kernel_direct_capable={}",
                                report.vmcompute_service_state, report.linux_kernel_direct_capable
                            ));
                            if !hcs_ok {
                                remediation.push(report.error.unwrap_or_else(|| {
                                    "Hyper-V HCS LinuxKernelDirect (schema >= 2.2) unavailable"
                                        .into()
                                }));
                            }
                        }
                        Ok(HcsControlResponse::Error { message }) => {
                            remediation.push(format!("berth-vmhost error: {message}"));
                        }
                        Ok(other) => {
                            remediation.push(format!("unexpected probe response: {other:?}"));
                        }
                        Err(err) => {
                            remediation.push(format!("berth-vmhost probe failed: {err}"));
                        }
                    }
                }
                HostVmCapabilities {
                    backend_name: BACKEND_NAME,
                    available: hcs_ok && remediation.is_empty(),
                    platform: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    kvm_available: false,
                    hcs_available: hcs_ok,
                    apple_vz_available: false,
                    is_wsl2: false,
                    details,
                    remediation: if remediation.is_empty() {
                        None
                    } else {
                        Some(remediation.join("; "))
                    },
                }
            }
        }
    }

    fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
        let mut hcs_spec =
            build_hcs_vm_spec(spec, &self.config.owner, &self.config.hv_socket_sddl)?;
        if spec.layers.base_writable {
            self.apply_writable_vhdx_acl(&spec.layers.base_layer_path)?;
        }
        if hcs_spec.com1_named_pipe.is_none()
            && let Some(ref pipe) = self.config.com1_named_pipe
        {
            validate_local_pipe_path(pipe)?;
            hcs_spec.com1_named_pipe = Some(pipe.clone());
            if !hcs_spec.kernel_cmd_line.contains("console=ttyS0") {
                hcs_spec.kernel_cmd_line =
                    format!("console=ttyS0,115200n8 {}", hcs_spec.kernel_cmd_line);
            }
        }
        let resp = self.send_control_rpc(&HcsControlRequest::EnsureVm {
            vm_id: spec.vm_id.clone(),
            spec: Box::new(hcs_spec),
        })?;
        match resp {
            HcsControlResponse::VmReady {
                vm_id, runtime_id, ..
            } => {
                let handle = VmHandle {
                    vm_id: vm_id.clone(),
                    account_key: spec.account_key.clone(),
                    backend_name: BACKEND_NAME.to_string(),
                    generation_id: spec.generation_id.clone(),
                    runtime_id,
                    control_endpoint: self.config.pipe_path.clone(),
                    vsock_cid: None,
                    vsock_port: spec.vsock_port,
                    pid: None,
                    created_at_unix: Utc::now().timestamp(),
                };
                self.handles
                    .lock()
                    .expect("hcs handles lock poisoned")
                    .insert(vm_id, handle.clone());
                Ok(handle)
            }
            HcsControlResponse::Error { message } => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message,
            }),
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected EnsureVm response: {other:?}"),
            }),
        }
    }

    fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
        let rt_handle = tokio::runtime::Handle::try_current().map_err(|_| VmError::Backend {
            backend: BACKEND_NAME,
            message: "tokio runtime is required to open GuestTransport".into(),
        })?;
        validate_local_pipe_path(&self.config.pipe_path)?;
        let boot_wait = Duration::from_millis(u64::from(self.config.boot_wait_timeout_ms));
        let rpc_timeout = self.rpc_timeout().max(boot_wait);
        let boot_deadline = Instant::now() + boot_wait;

        match self.execution_mode() {
            HcsExecutionMode::Wsl2Bridge => {
                let (guard, mut stdin, mut stdout) = loop {
                    let mut guard = self.spawn_wsl2_bridge()?;
                    let mut stdin = guard.take_stdin()?;
                    let mut stdout = guard.take_stdout()?;
                    let open_req = HcsControlRequest::OpenHvSocket {
                        vm_id: handle.vm_id.clone(),
                        port: handle.vsock_port,
                    };

                    let (tx, rx) = std::sync::mpsc::channel::<
                        Result<(ChildStdin, ChildStdout, Option<HcsControlResponse>), VmError>,
                    >();
                    std::thread::spawn(move || {
                        let res = (|| {
                            write_hcs_control_frame(&mut stdin, &open_req)?;
                            let resp: Option<HcsControlResponse> =
                                read_hcs_control_frame(&mut stdout)?;
                            Ok((stdin, stdout, resp))
                        })();
                        let _ = tx.send(res);
                    });

                    let attempt_timeout = rpc_timeout
                        .min(
                            boot_deadline
                                .saturating_duration_since(Instant::now())
                                .max(Duration::from_millis(200)),
                        );
                    let (stdin, stdout, resp) = match rx.recv_timeout(attempt_timeout) {
                        Ok(Ok(parts)) => parts,
                        Ok(Err(err)) => {
                            guard.kill_and_reap();
                            return Err(err);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            guard.kill_and_reap();
                            return Err(VmError::Timeout(format!(
                                "berth-bridge.exe OpenHvSocket timed out after {attempt_timeout:?}"
                            )));
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            guard.kill_and_reap();
                            return Err(VmError::Backend {
                                backend: BACKEND_NAME,
                                message:
                                    "berth-bridge.exe OpenHvSocket worker terminated unexpectedly"
                                        .into(),
                            });
                        }
                    };

                    match resp {
                        Some(HcsControlResponse::StreamReady { .. }) => {
                            break (guard, stdin, stdout);
                        }
                        Some(HcsControlResponse::Error { message }) => {
                            guard.kill_and_reap();
                            if Self::is_transient_hvsocket_boot_error(&message)
                                && Instant::now() < boot_deadline
                            {
                                let remaining = boot_deadline.saturating_duration_since(Instant::now());
                                std::thread::sleep(HCS_BOOT_RETRY_INTERVAL.min(remaining));
                                continue;
                            }
                            return Err(VmError::Backend {
                                backend: BACKEND_NAME,
                                message,
                            });
                        }
                        other => {
                            guard.kill_and_reap();
                            return Err(VmError::Backend {
                                backend: BACKEND_NAME,
                                message: format!("unexpected OpenHvSocket response: {other:?}"),
                            });
                        }
                    }
                };

                // Bridge blocking stdio of berth-bridge.exe into an async duplex stream for StreamMux.
                // Both relay threads share the RAII BridgeChildGuard so the child is guaranteed
                // to be terminated and reaped when either direction closes.
                let shared_guard = Arc::new(Mutex::new(guard));
                let guard_for_out = Arc::clone(&shared_guard);
                let (mux_io, bridge_io) = tokio::io::duplex(256 * 1024);
                let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
                let rt_out = rt_handle.clone();
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        match stdout.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if rt_out.block_on(bridge_wr.write_all(&buf[..n])).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = rt_out.block_on(bridge_wr.shutdown());
                    guard_for_out
                        .lock()
                        .expect("bridge child guard lock poisoned")
                        .finish_graceful(Duration::from_millis(250));
                });
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        match rt_handle.block_on(bridge_rd.read(&mut buf)) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stdin.write_all(&buf[..n]).is_err() || stdin.flush().is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    drop(stdin);
                    shared_guard
                        .lock()
                        .expect("bridge child guard lock poisoned")
                        .finish_graceful(Duration::from_millis(250));
                });

                Ok(GuestTransport::new(berth_protocol::StreamMux::new_client(
                    mux_io,
                )))
            }
            HcsExecutionMode::NativeWindowsPipe => {
                #[cfg(windows)]
                {
                    let pipe_path = self.config.pipe_path.clone();
                    let auth_key = match self.config.auth_key_file.as_ref() {
                        Some(p) => Some(load_hcs_auth_key(p)?),
                        None => None,
                    };
                    let open_req = HcsControlRequest::OpenHvSocket {
                        vm_id: handle.vm_id.clone(),
                        port: handle.vsock_port,
                    };

                    let pipe = block_on_tokio_handle(&rt_handle, async move {
                        loop {
                            let attempt_timeout = rpc_timeout.min(
                                boot_deadline
                                    .saturating_duration_since(Instant::now())
                                    .max(Duration::from_millis(200)),
                            );
                            let pipe = open_windows_named_pipe(&pipe_path, attempt_timeout).await?;
                            let (mut pipe_rd, mut pipe_wr) = tokio::io::split(pipe);
                            let attempt = tokio::time::timeout(attempt_timeout, async {
                                if let Some(ref key) = auth_key {
                                    hcs_client_handshake_async(&mut pipe_rd, &mut pipe_wr, key)
                                        .await?;
                                }
                                write_hcs_control_frame_async(&mut pipe_wr, &open_req).await?;
                                let resp: Option<HcsControlResponse> =
                                    read_hcs_control_frame_async(&mut pipe_rd).await?;
                                Ok::<_, VmError>(resp)
                            })
                            .await
                            .map_err(|_| {
                                VmError::Timeout(format!(
                                    "Windows Named Pipe OpenHvSocket timed out after {attempt_timeout:?}"
                                ))
                            })??;

                            match attempt {
                                Some(HcsControlResponse::StreamReady { .. }) => {
                                    return Ok::<_, VmError>(pipe_rd.unsplit(pipe_wr));
                                }
                                Some(HcsControlResponse::Error { message }) => {
                                    drop((pipe_rd, pipe_wr));
                                    if Self::is_transient_hvsocket_boot_error(&message)
                                        && Instant::now() < boot_deadline
                                    {
                                        let remaining =
                                            boot_deadline.saturating_duration_since(Instant::now());
                                        tokio::time::sleep(HCS_BOOT_RETRY_INTERVAL.min(remaining))
                                            .await;
                                        continue;
                                    }
                                    return Err(VmError::Backend {
                                        backend: BACKEND_NAME,
                                        message,
                                    });
                                }
                                other => {
                                    return Err(VmError::Backend {
                                        backend: BACKEND_NAME,
                                        message: format!(
                                            "unexpected OpenHvSocket response: {other:?}"
                                        ),
                                    });
                                }
                            }
                        }
                    })?;

                    Ok(GuestTransport::new(berth_protocol::StreamMux::new_client(
                        pipe,
                    )))
                }
                #[cfg(not(windows))]
                {
                    Err(VmError::HostUnsupported {
                        backend: BACKEND_NAME,
                        reason: "NativeWindowsPipe mode is only supported on Windows".into(),
                    })
                }
            }
            HcsExecutionMode::Unsupported => Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "HcsBackend requires Windows or WSL2 Linux".into(),
            }),
        }
    }

    fn configure_memory(&self, handle: &VmHandle, policy: &MemoryPolicy) -> Result<(), VmError> {
        policy.validate()?;
        if !self
            .handles
            .lock()
            .expect("hcs handles lock poisoned")
            .contains_key(&handle.vm_id)
        {
            return Err(VmError::VmNotFound {
                vm_id: handle.vm_id.clone(),
            });
        }
        // HCS LinuxKernelDirect relies on Memory.AllowOvercommit configured at VM creation.
        Ok(())
    }

    fn shutdown_graceful(
        &self,
        handle: &VmHandle,
        _fstrim: bool,
        _grace: Duration,
    ) -> Result<(), VmError> {
        let resp = self.send_control_rpc(&HcsControlRequest::ShutdownVm {
            vm_id: handle.vm_id.clone(),
            force: false,
        })?;
        self.handles
            .lock()
            .expect("hcs handles lock poisoned")
            .remove(&handle.vm_id);
        match resp {
            HcsControlResponse::VmStopped { .. } => Ok(()),
            HcsControlResponse::Error { message } => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message,
            }),
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected ShutdownVm response: {other:?}"),
            }),
        }
    }

    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
        let resp = self.send_control_rpc(&HcsControlRequest::ShutdownVm {
            vm_id: handle.vm_id.clone(),
            force: true,
        })?;
        self.handles
            .lock()
            .expect("hcs handles lock poisoned")
            .remove(&handle.vm_id);
        match resp {
            HcsControlResponse::VmStopped { .. } => Ok(()),
            HcsControlResponse::Error { message } => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message,
            }),
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected ShutdownVm(force) response: {other:?}"),
            }),
        }
    }
}
