//! Unified Windows + WSL2 Hyper-V HCS Micro-VM backend (`HcsBackend`).
//!
//! Speaks the exact Wave-1 `berth-vmhost` wire protocol:
//! - Mutual HMAC-SHA256 challenge-response handshake (`BRTHAUTH` preamble,
//!   `berth-vmhost-server` / `berth-vmhost-client` domain separators).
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

use chrono::{FixedOffset, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::vm::backend::{
    AccountVmSpec, HostVmCapabilities, MemoryPolicy, RegionalProfile, ShutdownOutcome, VmBackend,
    VmError, VmHandle, WarmVmInfo, build_verity_kernel_cmdline, ct_eq, decode_hex_32,
    detect_hcs_mode, detect_wsl2, encode_hex, hmac_sha256,
};
use crate::vm::image_store::GenerationManifest;
use crate::vm::transport::GuestTransport;

const BACKEND_NAME: &str = "hcs";

/// Exact 8-byte mutual auth preamble shared with `berth-vmhost` and `berth-bridge`.
pub const HCS_AUTH_MAGIC: [u8; 8] = *b"BRTHAUTH";
const SERVER_DOMAIN_SEP: &[u8] = b"berth-vmhost-server";
const CLIENT_DOMAIN_SEP: &[u8] = b"berth-vmhost-client";

/// Maximum 4-byte BE length-prefixed JSON control frame size (1 MiB).
pub const MAX_HCS_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// Default strict SDDL for HvSocket bind/connect (SYSTEM + Builtin Admins only).
pub const DEFAULT_HCS_HVSOCKET_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Default `berth-vmhost` schema version (`2.2`, minimum for `LinuxKernelDirect`).
pub const HCS_MIN_SCHEMA_VERSION: HcsSchemaVersion = HcsSchemaVersion { major: 2, minor: 2 };

/// Default maximum wait time (in ms) for guest `AF_VSOCK` readiness after `HcsStartComputeSystem`.
pub const DEFAULT_HCS_BOOT_WAIT_TIMEOUT_MS: u32 = 15_000;

/// Minimum RPC timeout (in ms) for heavyweight VM lifecycle calls (`EnsureVm`, `ShutdownVm`).
/// Sized to safely cover `berth-vmhost` disk preparation + HCS create (30s) + start (30s) + query (10s).
const MIN_LIFECYCLE_RPC_TIMEOUT_MS: u32 = 90_000;

/// Short per-backend capability probe cache TTL to eliminate redundant `berth-bridge.exe`
/// `Ping` spawns across a single acquisition or `vm status` command (invalidated on RPC error).
const VMHOST_CAPABILITIES_CACHE_TTL: Duration = Duration::from_secs(15);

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
    /// Optional override for the HCS accounts root (`<store_parent>/accounts`)
    /// used to inspect per-VM `home.vhdx.unpreserved-projection.json` markers.
    pub accounts_dir: Option<PathBuf>,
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

fn wsl2_win_profile_cache_path() -> Option<PathBuf> {
    if let Some(xdg) = non_empty_env("XDG_CACHE_HOME") {
        return Some(PathBuf::from(xdg).join("berth").join("wsl-win-profile"));
    }
    dirs::home_dir().map(|h| h.join(".cache").join("berth").join("wsl-win-profile"))
}

fn read_validated_wsl2_profile_cache(cache_path: &Path) -> Option<PathBuf> {
    let raw = std::fs::read_to_string(cache_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with("/mnt/")
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b == 0 || b < 0x20)
    {
        return None;
    }
    let path = PathBuf::from(trimmed);
    path.is_dir().then_some(path)
}

fn persist_wsl2_profile_cache_atomic(cache_path: &Path, profile: &Path) {
    let Some(parent) = cache_path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = parent.join(format!(
        ".wsl-win-profile.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut bytes = profile.to_string_lossy().into_owned().into_bytes();
    bytes.push(b'\n');
    if std::fs::write(&tmp, &bytes).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp, cache_path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

fn probe_wsl2_windows_profile_via_cmd() -> Option<PathBuf> {
    let output = Command::new("cmd.exe")
        .args(["/d", "/c", "echo", "%USERPROFILE%"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next()?.trim();
    if line.is_empty() || line.eq_ignore_ascii_case("%USERPROFILE%") {
        return None;
    }
    let mnt = windows_path_to_wsl_mnt(line)?;
    mnt.is_dir().then_some(mnt)
}

fn probe_wsl2_windows_profile_via_powershell() -> Option<PathBuf> {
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
}

/// Resolves the real Windows user profile folder on WSL2, converting `<DRIVE>:\...`
/// to `/mnt/<drive>/...`. Uses a validated on-disk cache (`<1ms`), falling back to
/// fast `cmd.exe /d /c echo %USERPROFILE%` (~36ms) and finally `powershell.exe`
/// only if `cmd.exe` fails; cached per process and never guesses `$USER` or hardcodes `C:`.
pub fn resolve_wsl2_windows_profile_mnt() -> Option<PathBuf> {
    if !detect_wsl2() {
        return None;
    }
    static CACHED: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let cache_path = wsl2_win_profile_cache_path();
            if let Some(ref p) = cache_path
                && let Some(cached) = read_validated_wsl2_profile_cache(p)
            {
                return Some(cached);
            }
            let resolved = probe_wsl2_windows_profile_via_cmd()
                .or_else(probe_wsl2_windows_profile_via_powershell)?;
            if let Some(ref p) = cache_path {
                persist_wsl2_profile_cache_atomic(p, &resolved);
            }
            Some(resolved)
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
            accounts_dir: None,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_vhdx: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default)]
    pub active_connections: usize,
    #[serde(default)]
    pub last_used_unix: i64,
    #[serde(default)]
    pub prewarmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_disk_path: Option<String>,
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
        #[serde(default)]
        recycle_if_idle: bool,
        #[serde(default)]
        persist_warm: bool,
    },
    OpenHvSocket {
        vm_id: String,
        port: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_id: Option<String>,
    },
    ShutdownVm {
        vm_id: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        persisted_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_id: Option<String>,
    },
    /// Distinct runtime-bound shutdown op rejected fail-closed by pre-8.14.0
    /// `berth-vmhost` daemons that would otherwise ignore `expected_runtime_id`.
    ShutdownVmBound {
        vm_id: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        persisted_only: bool,
        expected_runtime_id: String,
    },
    ListVms,
    Quiesce {
        enable: bool,
    },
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
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    VmReady {
        vm_id: String,
        runtime_id: String,
        state: String,
        allowed_ports: Vec<u32>,
        #[serde(default)]
        reused_warm: bool,
    },
    StreamReady {
        vm_id: String,
        runtime_id: String,
        port: u32,
        service_guid: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    VmStopped {
        vm_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forced: Option<bool>,
    },
    VmList {
        managed: Vec<HcsManagedVmMetadata>,
        hcs_systems: Vec<HcsComputeSystemInfo>,
    },
    Ok,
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

/// Converts a Windows `<DRIVE>:\...` path reported by `berth-vmhost` into a
/// host-accessible path (`/mnt/<drive>/...` under WSL2; verbatim on Windows).
fn windows_path_to_host_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if detect_wsl2() {
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            let drive = (bytes[0] as char).to_ascii_lowercase();
            let tail = trimmed[3..].replace('\\', "/");
            return Some(PathBuf::from(format!("/mnt/{drive}/{tail}")));
        }
        if trimmed.starts_with('/') {
            return Some(PathBuf::from(trimmed));
        }
        return None;
    }
    Some(PathBuf::from(trimmed))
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
    build_hcs_vm_spec_for_mode(spec, owner, hv_socket_sddl, false)
}

/// Computes the disposable writable rootfs VHDX path next to `home_disk_path`.
pub fn disposable_root_vhdx_path_for_home(home_disk_path: &Path) -> PathBuf {
    let home_name = home_disk_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("home.vhdx");
    home_disk_path.with_file_name(format!("{home_name}.root-rw.vhdx"))
}

/// Builds a validated `berth-vmhost` [`HcsLinuxKernelDirectVmSpec`] from [`AccountVmSpec`].
///
/// When `managed_root_clone == true` and Layer 1 is a direct-boot `ext4` image
/// (no initrd), targets `<home>.root-rw.vhdx` as writable LUN 0 and records the
/// verified golden Layer 1 path in `base_template_vhdx` so `berth-vmhost` clones
/// it natively on Windows ONLY on cold boot, drift recycle, or post-reboot pre-warm.
pub fn build_hcs_vm_spec_for_mode(
    spec: &AccountVmSpec,
    owner: &str,
    hv_socket_sddl: &str,
    managed_root_clone: bool,
) -> Result<HcsLinuxKernelDirectVmSpec, VmError> {
    spec.validate()?;

    let kernel_file_path = to_windows_path(&spec.layers.kernel_path)?;
    let init_rd_path = match spec.layers.initrd_path.as_ref() {
        Some(p) => Some(to_windows_path(p)?),
        None => None,
    };

    let use_managed_ext4_clone = managed_root_clone
        && spec.layers.effective_base_fs_format() == "ext4"
        && spec.layers.initrd_path.is_none();

    let (lun0_path, lun0_read_only, base_template_vhdx, effective_base_writable) =
        if use_managed_ext4_clone {
            let clone_path = disposable_root_vhdx_path_for_home(&spec.layers.home_disk_path);
            (
                to_windows_path(&clone_path)?,
                false,
                Some(to_windows_path(&spec.layers.base_layer_path)?),
                true,
            )
        } else {
            (
                to_windows_path(&spec.layers.base_layer_path)?,
                !spec.layers.base_writable,
                None,
                spec.layers.base_writable,
            )
        };

    let mut scsi_attachments = vec![
        HcsScsiVhdxAttachment {
            lun: 0,
            path: lun0_path,
            read_only: lun0_read_only,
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

    if !use_managed_ext4_clone {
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
    }

    let default_cmdline = match (
        spec.layers.effective_base_fs_format(),
        effective_base_writable,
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
        generation_id: Some(spec.generation_id.clone()),
        timezone: spec.regional_profile.as_ref().map(|r| r.timezone.clone()),
        locale: spec.regional_profile.as_ref().map(|r| r.locale.clone()),
        country_code: spec
            .regional_profile
            .as_ref()
            .map(|r| r.country_code.clone()),
        hostname: None,
        base_template_vhdx,
    })
}

fn normalize_windows_path_for_digest(path: &str) -> String {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

/// Computes the exact canonical SHA-256 spec digest matching
/// `berth_vmhost::hcs_ffi::LinuxKernelDirectVmSpec::normalized_spec_digest`.
pub fn hcs_normalized_spec_digest(
    spec: &HcsLinuxKernelDirectVmSpec,
    owner_sid: Option<&str>,
) -> Result<String, VmError> {
    use sha2::{Digest, Sha256};

    #[derive(Serialize)]
    struct NormalizedDisk {
        lun: u8,
        path: String,
        read_only: bool,
    }

    #[derive(Serialize)]
    struct NormalizedVmSpec {
        generation: &'static str,
        schema_major: u32,
        schema_minor: u32,
        owner: String,
        kernel_file_path: String,
        init_rd_path: Option<String>,
        kernel_cmd_line: String,
        processor_count: u32,
        memory_mb: u64,
        allow_overcommit: bool,
        scsi_attachments: Vec<NormalizedDisk>,
        hv_socket_system_id: Option<String>,
        vsock_ports: Vec<u32>,
        hv_socket_sddl: String,
        com1_named_pipe: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        generation_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timezone: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        country_code: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        base_template_vhdx: Option<String>,
    }

    let mut hv_socket_sddl = spec.hv_socket_sddl.trim().to_string();
    if let Some(sid) = owner_sid
        && !sid.is_empty()
        && !hv_socket_sddl.contains(sid)
    {
        hv_socket_sddl = format!("{hv_socket_sddl}(A;;FA;;;{sid})");
    }

    let mut scsi_attachments: Vec<NormalizedDisk> = spec
        .scsi_attachments
        .iter()
        .map(|d| NormalizedDisk {
            lun: d.lun,
            path: normalize_windows_path_for_digest(&d.path),
            read_only: d.read_only,
        })
        .collect();
    scsi_attachments.sort_by_key(|d| d.lun);

    let vsock_ports: Vec<u32> = spec
        .vsock_ports
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let hv_socket_system_id = match spec.hv_socket_system_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
            let parsed = uuid::Uuid::parse_str(trimmed).map_err(|e| {
                VmError::InvalidConfig(format!("invalid hv_socket_system_id '{raw}': {e}"))
            })?;
            Some(parsed.to_string())
        }
        None => None,
    };

    let init_rd_path = spec
        .init_rd_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_windows_path_for_digest);
    let com1_named_pipe = spec
        .com1_named_pipe
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| non_empty_env("BERTH_VMHOST_COM1_PIPE"));
    let normalize_opt_str = |v: &Option<String>| -> Option<String> {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let base_template_vhdx = spec
        .base_template_vhdx
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_windows_path_for_digest);

    let normalized = NormalizedVmSpec {
        generation: "LinuxKernelDirect",
        schema_major: spec.schema_version.major,
        schema_minor: spec.schema_version.minor,
        owner: spec.owner.trim().to_string(),
        kernel_file_path: normalize_windows_path_for_digest(&spec.kernel_file_path),
        init_rd_path,
        kernel_cmd_line: spec.kernel_cmd_line.trim().to_string(),
        processor_count: spec.processor_count,
        memory_mb: spec.memory_mb,
        allow_overcommit: spec.allow_overcommit,
        scsi_attachments,
        hv_socket_system_id,
        vsock_ports,
        hv_socket_sddl,
        com1_named_pipe,
        generation_id: normalize_opt_str(&spec.generation_id),
        timezone: normalize_opt_str(&spec.timezone),
        locale: normalize_opt_str(&spec.locale),
        country_code: normalize_opt_str(&spec.country_code),
        hostname: normalize_opt_str(&spec.hostname),
        base_template_vhdx,
    };
    let bytes = serde_json::to_vec(&normalized).map_err(|e| VmError::Backend {
        backend: BACKEND_NAME,
        message: format!("serialize normalized HCS spec: {e}"),
    })?;
    Ok(encode_hex(&Sha256::digest(&bytes)))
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
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        let deadline = Instant::now() + wait_budget;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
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

#[derive(Debug, Clone)]
struct VmHostProbeCache {
    warm_vm: bool,
    multi_session: bool,
    runtime_bound_shutdown: bool,
    owner_sid: String,
    probed_at: Instant,
}

fn warm_vm_disabled_by_env() -> bool {
    non_empty_env("BERTH_VM_NO_WARM")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Unified Windows + WSL2 Hyper-V HCS Micro-VM backend.
pub struct HcsBackend {
    config: HcsConfig,
    handles: Mutex<HashMap<String, VmHandle>>,
    vmhost_probe_cache: Mutex<Option<VmHostProbeCache>>,
}

impl HcsBackend {
    pub fn new(config: HcsConfig) -> Self {
        Self {
            config,
            handles: Mutex::new(HashMap::new()),
            vmhost_probe_cache: Mutex::new(None),
        }
    }

    fn invalidate_vmhost_probe_cache(&self) {
        if let Ok(mut guard) = self.vmhost_probe_cache.lock() {
            *guard = None;
        }
    }

    fn probe_vmhost_capabilities(&self) -> Option<VmHostProbeCache> {
        if let Ok(guard) = self.vmhost_probe_cache.lock()
            && let Some(ref cached) = *guard
            && cached.probed_at.elapsed() < VMHOST_CAPABILITIES_CACHE_TTL
        {
            return Some(cached.clone());
        }
        self.probe_vmhost_capabilities_fresh()
    }

    fn probe_vmhost_capabilities_fresh(&self) -> Option<VmHostProbeCache> {
        if self.execution_mode() == HcsExecutionMode::Unsupported {
            return None;
        }
        let nonce = Self::random_ping_nonce();
        let Ok(HcsControlResponse::Pong {
            nonce: resp_nonce,
            owner_sid,
            features,
            ..
        }) = self.send_control_rpc(&HcsControlRequest::Ping {
            nonce: nonce.clone(),
        })
        else {
            self.invalidate_vmhost_probe_cache();
            return None;
        };
        if resp_nonce != nonce {
            self.invalidate_vmhost_probe_cache();
            return None;
        }
        let cache = VmHostProbeCache {
            warm_vm: features.iter().any(|f| f == "warm_vm"),
            multi_session: features.iter().any(|f| f == "multi_session"),
            runtime_bound_shutdown: features.iter().any(|f| f == "runtime_bound_shutdown"),
            owner_sid,
            probed_at: Instant::now(),
        };
        if let Ok(mut guard) = self.vmhost_probe_cache.lock() {
            *guard = Some(cache.clone());
        }
        Some(cache)
    }

    /// Queries `berth-vmhost` for all managed warm VMs and live HCS compute systems.
    pub fn list_warm_vms(
        &self,
    ) -> Result<(Vec<HcsManagedVmMetadata>, Vec<HcsComputeSystemInfo>), VmError> {
        match self.send_control_rpc(&HcsControlRequest::ListVms)? {
            HcsControlResponse::VmList {
                managed,
                hcs_systems,
            } => Ok((managed, hcs_systems)),
            HcsControlResponse::Error { message } => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message,
            }),
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected ListVms response: {other:?}"),
            }),
        }
    }

    fn build_effective_hcs_spec(
        &self,
        spec: &AccountVmSpec,
        managed_root_clone: bool,
    ) -> Result<HcsLinuxKernelDirectVmSpec, VmError> {
        let mut hcs_spec = build_hcs_vm_spec_for_mode(
            spec,
            &self.config.owner,
            &self.config.hv_socket_sddl,
            managed_root_clone,
        )?;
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
        Ok(hcs_spec)
    }

    pub fn execution_mode(&self) -> HcsExecutionMode {
        self.config.mode_override.unwrap_or_else(detect_hcs_mode)
    }

    fn resolve_bridge_exe(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.config.bridge_exe_path {
            return p.is_file().then(|| p.clone());
        }
        for dir in Self::windows_companion_search_dirs(None) {
            let candidate = dir.join("berth-bridge.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        which::which("berth-bridge.exe").ok()
    }

    fn windows_companion_search_dirs(extra_dir: Option<&Path>) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(d) = extra_dir {
            dirs.push(d.to_path_buf());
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
        dirs
    }

    fn resolve_vmhost_exe(&self) -> Option<PathBuf> {
        let bridge_dir = self
            .resolve_bridge_exe()
            .and_then(|b| b.parent().map(Path::to_path_buf));
        for dir in Self::windows_companion_search_dirs(bridge_dir.as_deref()) {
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
                message: format!(
                    "failed to invoke `{}` --apply-disk-acl: {e}",
                    vmhost.display()
                ),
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
            HcsControlRequest::EnsureVm { .. }
            | HcsControlRequest::ShutdownVm { .. }
            | HcsControlRequest::ShutdownVmBound { .. } => self
                .config
                .connect_timeout_ms
                .max(MIN_LIFECYCLE_RPC_TIMEOUT_MS),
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
                        // Stdin was already dropped before the worker signaled completion;
                        // poll briefly (25ms max at 2ms cadence) and reap cleanly without
                        // incurring a 250ms per-RPC exit penalty.
                        guard.finish_graceful(Duration::from_millis(25));
                        resp
                    }
                    Ok(Err(err)) => {
                        guard.kill_and_reap();
                        self.invalidate_vmhost_probe_cache();
                        return Err(err);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        guard.kill_and_reap();
                        self.invalidate_vmhost_probe_cache();
                        return Err(VmError::Timeout(format!(
                            "berth-bridge.exe control RPC timed out after {rpc_timeout:?}"
                        )));
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        guard.kill_and_reap();
                        self.invalidate_vmhost_probe_cache();
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: "berth-bridge.exe RPC worker terminated unexpectedly".into(),
                        });
                    }
                };
                resp.ok_or_else(|| {
                    self.invalidate_vmhost_probe_cache();
                    VmError::Backend {
                        backend: BACKEND_NAME,
                        message: "berth-vmhost closed connection before replying".into(),
                    }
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

                    let res = if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
                        block_on_tokio_handle(&rt_handle, rpc_fut)
                    } else {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(rpc_fut)
                    };
                    if res.is_err() {
                        self.invalidate_vmhost_probe_cache();
                    }
                    res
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

    /// Quiesces (`enable == true`) or resumes (`enable == false`) new VM
    /// admissions inside `berth-vmhost` for race-free service uninstall.
    pub fn quiesce(&self, enable: bool) -> Result<(), VmError> {
        match self.send_control_rpc(&HcsControlRequest::Quiesce { enable })? {
            HcsControlResponse::Ok => Ok(()),
            HcsControlResponse::Error { message } => Err(VmError::LockConflict(message)),
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected Quiesce response: {other:?}"),
            }),
        }
    }

    /// Generates a fresh 16-byte random hex nonce for `HcsControlRequest::Ping`.
    pub fn random_ping_nonce() -> String {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        encode_hex(&bytes)
    }

    fn resolve_accounts_dir(&self) -> Option<PathBuf> {
        if let Some(ref explicit) = self.config.accounts_dir {
            return Some(explicit.clone());
        }
        let paths = crate::berth::BerthPaths::from_env();
        let store_dir = crate::berth::resolve_live_vm_store_dir(&paths.state_dir, None);
        Some(
            store_dir
                .parent()
                .unwrap_or(&paths.state_dir)
                .join("accounts"),
        )
    }

    #[cfg(test)]
    fn has_unpreserved_projection_for_vm(&self, accounts_dir: Option<&Path>, vm_id: &str) -> bool {
        has_unpreserved_projection_in_accounts_dir(accounts_dir, vm_id)
    }
}

fn has_unpreserved_projection_in_accounts_dir(accounts_dir: Option<&Path>, vm_id: &str) -> bool {
    let Some(root) = accounts_dir else {
        return false;
    };
    let account_key = vm_id.strip_prefix("vm-").unwrap_or(vm_id);
    if crate::vm::backend::validate_safe_id(account_key, "account_key").is_err() {
        return false;
    }
    let home_vhdx = root.join(account_key).join("home.vhdx");
    crate::vm::read_unpreserved_projection_marker_info(&home_vhdx).is_some()
}

/// Translates raw `berth-vmhost` managed metadata and live HCS compute-system
/// enumeration into [`WarmVmInfo`] records. Terminal HCS compute systems are
/// filtered out, while non-terminal untracked Berth VMs (such as `Paused`) are
/// surfaced with `activity_known = false` and `home_disk_path = None`.
pub fn translate_hcs_warm_inventory(
    owner: &str,
    pipe_path: &str,
    accounts_dir: Option<&Path>,
    activity_known: bool,
    managed: Vec<HcsManagedVmMetadata>,
    hcs_systems: Vec<HcsComputeSystemInfo>,
) -> Vec<WarmVmInfo> {
    let mut out = Vec::new();
    for entry in managed {
        let is_non_running_persisted = entry.state.eq_ignore_ascii_case("Prewarming")
            || entry.state.eq_ignore_ascii_case("Persisted");
        let matching_hcs = hcs_systems.iter().find(|sys| {
            sys.id.eq_ignore_ascii_case(&entry.vm_id)
                && sys.owner.eq_ignore_ascii_case(owner)
                && sys.system_type.eq_ignore_ascii_case("VirtualMachine")
        });
        let live_running =
            matching_hcs.is_some_and(|sys| sys.state.eq_ignore_ascii_case("Running"));
        let non_terminal_untracked = is_non_running_persisted
            && matching_hcs.is_some_and(|sys| {
                !(sys.state.eq_ignore_ascii_case("Stopped")
                    || sys.state.eq_ignore_ascii_case("Off")
                    || sys.state.eq_ignore_ascii_case("Terminated")
                    || sys.state.eq_ignore_ascii_case("Exited")
                    || sys.state.eq_ignore_ascii_case("Aborted"))
            });
        if !live_running && !is_non_running_persisted {
            continue;
        }
        let regional_profile = match (
            entry.timezone.clone(),
            entry.locale.clone(),
            entry.country_code.clone(),
        ) {
            (Some(timezone), Some(locale), Some(country_code)) => Some(RegionalProfile {
                timezone,
                locale,
                country_code,
            }),
            _ => None,
        };
        let effective_state = if live_running {
            "Running".to_string()
        } else if non_terminal_untracked {
            matching_hcs.map(|s| s.state.clone()).unwrap_or(entry.state)
        } else {
            entry.state
        };
        // P1-15: Preserve live HCS runtime_id when persisted warm entry has an
        // empty runtime_id (e.g. after daemon restart) so forced shutdown ALWAYS
        // verifies `expected_runtime_id` against the exact live HCS instance!
        let effective_runtime_id = if !entry.runtime_id.trim().is_empty() {
            entry.runtime_id
        } else {
            matching_hcs
                .and_then(|s| s.runtime_id.clone())
                .unwrap_or_default()
        };
        let authoritative_home_disk = entry
            .home_disk_path
            .as_deref()
            .and_then(windows_path_to_host_path);
        let has_unpreserved_projection = match authoritative_home_disk.as_deref() {
            Some(disk) => crate::vm::read_unpreserved_projection_marker_info(disk).is_some(),
            None => has_unpreserved_projection_in_accounts_dir(accounts_dir, &entry.vm_id),
        };
        out.push(WarmVmInfo {
            vm_id: entry.vm_id,
            runtime_id: effective_runtime_id,
            state: effective_state,
            generation_id: entry.generation_id,
            regional_profile,
            spec_digest: entry.spec_digest,
            active_connections: entry.active_connections,
            activity_known: activity_known && !non_terminal_untracked,
            last_used_unix: entry.last_used_unix,
            prewarmed: entry.prewarmed,
            has_unpreserved_projection,
            control_endpoint: live_running.then(|| pipe_path.to_string()),
            home_disk_path: authoritative_home_disk,
        });
    }
    // Also surface any untracked live Berth-owned HCS compute systems
    // (`vm-*`, Owner matching `owner`, SystemType VirtualMachine)
    // that exist outside `managed` (e.g. across a daemon restart) so callers
    // NEVER mistake a live untracked Berth VM for absent and unpin its ref,
    // while NEVER touching unrelated Windows/Hyper-V/WSL compute systems!
    for sys in hcs_systems {
        let is_terminal = sys.state.eq_ignore_ascii_case("Stopped")
            || sys.state.eq_ignore_ascii_case("Off")
            || sys.state.eq_ignore_ascii_case("Terminated")
            || sys.state.eq_ignore_ascii_case("Exited")
            || sys.state.eq_ignore_ascii_case("Aborted");
        let is_berth_owned = sys.owner.eq_ignore_ascii_case(owner)
            && sys.system_type.eq_ignore_ascii_case("VirtualMachine")
            && sys.id.to_ascii_lowercase().starts_with("vm-");
        if is_terminal || !is_berth_owned {
            continue;
        }
        if out.iter().any(|w| w.vm_id.eq_ignore_ascii_case(&sys.id)) {
            continue;
        }
        let has_unpreserved_projection =
            has_unpreserved_projection_in_accounts_dir(accounts_dir, &sys.id);
        out.push(WarmVmInfo {
            vm_id: sys.id,
            runtime_id: sys.runtime_id.unwrap_or_default(),
            state: sys.state,
            generation_id: None,
            regional_profile: None,
            spec_digest: String::new(),
            active_connections: 0,
            activity_known: false,
            last_used_unix: 0,
            prewarmed: false,
            has_unpreserved_projection,
            control_endpoint: None,
            home_disk_path: None,
        });
    }
    out.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
    out
}

impl VmBackend for HcsBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn supports_persistent_warm_vm(&self) -> bool {
        if warm_vm_disabled_by_env() {
            return false;
        }
        self.probe_vmhost_capabilities().is_some_and(|c| c.warm_vm)
    }

    fn supports_multi_session_vmhost(&self) -> bool {
        if warm_vm_disabled_by_env() {
            return false;
        }
        self.probe_vmhost_capabilities()
            .is_some_and(|c| c.multi_session)
    }

    fn acquisition_strategy_snapshot(&self) -> Result<crate::vm::VmHostStrategySnapshot, VmError> {
        // Round 15 P1-1: Derive all acquisition strategy flags from ONE live
        // capability probe so transient daemon hiccups can never produce a
        // split-brain shared-lock + direct-mode acquisition!
        let caps = self
            .probe_vmhost_capabilities_fresh()
            .ok_or_else(|| VmError::Backend {
                backend: BACKEND_NAME,
                message: "HCS vmhost capability probe failed before acquisition; aborting cleanly without mutating locks or pins".into(),
            })?;
        let no_warm = warm_vm_disabled_by_env();
        let persistent_warm = !no_warm && caps.warm_vm;
        let multi_session_vmhost = persistent_warm && caps.multi_session;
        Ok(crate::vm::VmHostStrategySnapshot {
            persistent_warm,
            multi_session_vmhost,
            owns_vm_lifetime_disk_lock: caps.multi_session,
            manages_writable_root_clone: persistent_warm,
        })
    }

    fn confirmed_single_session_vmhost(&self) -> bool {
        // Round 12 P1-2: Always revalidate live capabilities before destructive
        // paths so a cached legacy capability can never survive a daemon upgrade.
        self.probe_vmhost_capabilities_fresh()
            .is_some_and(|c| !c.multi_session)
    }

    fn owns_vm_lifetime_disk_lock(&self) -> bool {
        // `berth-vmhost` advertising `multi_session` ALWAYS acquires and holds
        // `<home.vhdx>.lock` for every VM's full lifetime (both warm and
        // `BERTH_VM_NO_WARM=1` direct-mode launches), so all CLI clients MUST
        // use `.session.lock` + daemon preflight consistently rather than
        // self-conflicting on `<home.vhdx>.lock` or bypassing warm-VM protection.
        self.probe_vmhost_capabilities()
            .is_some_and(|c| c.multi_session)
    }

    fn manages_writable_root_clone(&self) -> bool {
        self.supports_persistent_warm_vm()
    }

    fn list_warm_vms_info(&self) -> Result<Vec<WarmVmInfo>, VmError> {
        if self.execution_mode() == HcsExecutionMode::Unsupported {
            return Ok(Vec::new());
        }
        let accounts_dir = self.resolve_accounts_dir();
        let activity_known = self.probe_vmhost_capabilities().is_some_and(|c| c.warm_vm);
        let (managed, hcs_systems) = self.list_warm_vms()?;
        Ok(translate_hcs_warm_inventory(
            &self.config.owner,
            &self.config.pipe_path,
            accounts_dir.as_deref(),
            activity_known,
            managed,
            hcs_systems,
        ))
    }

    fn inspect_warm_vm(&self, vm_id: &str) -> Result<Option<WarmVmInfo>, VmError> {
        if self.execution_mode() == HcsExecutionMode::Unsupported {
            return Ok(None);
        }
        Ok(self
            .list_warm_vms_info()?
            .into_iter()
            .find(|w| w.vm_id.eq_ignore_ascii_case(vm_id)))
    }

    fn warm_vm_matches_spec(
        &self,
        warm: &WarmVmInfo,
        spec: &AccountVmSpec,
    ) -> Result<bool, VmError> {
        if !warm.state.eq_ignore_ascii_case("Running") {
            return Ok(false);
        }
        if warm.generation_id.as_deref() != Some(spec.generation_id.as_str()) {
            return Ok(false);
        }
        if warm.regional_profile != spec.regional_profile {
            return Ok(false);
        }
        let warm_enabled = self.supports_persistent_warm_vm();
        let hcs_spec = self.build_effective_hcs_spec(spec, warm_enabled)?;
        let owner_sid = self.probe_vmhost_capabilities().map(|c| c.owner_sid);
        let expected_digest = hcs_normalized_spec_digest(&hcs_spec, owner_sid.as_deref())?;
        Ok(!warm.spec_digest.is_empty() && warm.spec_digest == expected_digest)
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
        let warm_enabled = self.supports_persistent_warm_vm();
        let hcs_spec = self.build_effective_hcs_spec(spec, warm_enabled)?;
        if !warm_enabled && spec.layers.base_writable {
            self.apply_writable_vhdx_acl(&spec.layers.base_layer_path)?;
        }
        // Keep `recycle_if_idle: false` so `berth-vmhost` never silently recycles
        // a drifted running VM without `VmManager` confirming guest `__shutdown_ready__`.
        let resp = self.send_control_rpc(&HcsControlRequest::EnsureVm {
            vm_id: spec.vm_id.clone(),
            spec: Box::new(hcs_spec),
            recycle_if_idle: false,
            persist_warm: warm_enabled,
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
            HcsControlResponse::Error { message } => {
                if message.to_ascii_lowercase().contains("is busy") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message,
                    })
                }
            }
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
                let (
                    guard,
                    mut stdin,
                    mut stdout,
                    relay_supports_truncated,
                    relay_supports_bound_shutdown,
                ) = loop {
                    let mut guard = self.spawn_wsl2_bridge()?;
                    let mut stdin = guard.take_stdin()?;
                    let mut stdout = guard.take_stdout()?;
                    let open_req = HcsControlRequest::OpenHvSocket {
                        vm_id: handle.vm_id.clone(),
                        port: handle.vsock_port,
                        expected_runtime_id: (!handle.runtime_id.is_empty())
                            .then(|| handle.runtime_id.clone()),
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

                    let attempt_timeout = rpc_timeout.min(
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
                        Some(HcsControlResponse::StreamReady {
                            vm_id: resp_vm_id,
                            runtime_id: resp_runtime_id,
                            features: resp_features,
                            ..
                        }) => {
                            if !resp_vm_id.eq_ignore_ascii_case(&handle.vm_id)
                                || (!handle.runtime_id.is_empty()
                                    && !resp_runtime_id.eq_ignore_ascii_case(&handle.runtime_id))
                            {
                                guard.kill_and_reap();
                                return Err(VmError::LockConflict(format!(
                                    "HCS StreamReady identity mismatch (expected vm_id='{}' runtime_id='{}', got vm_id='{}' runtime_id='{}')",
                                    handle.vm_id, handle.runtime_id, resp_vm_id, resp_runtime_id
                                )));
                            }
                            let relay_supports_truncated =
                                resp_features.iter().any(|f| f == "workflow_sync_truncated");
                            let relay_supports_bound_shutdown =
                                resp_features.iter().any(|f| f == "runtime_bound_shutdown");
                            break (
                                guard,
                                stdin,
                                stdout,
                                relay_supports_truncated,
                                relay_supports_bound_shutdown,
                            );
                        }
                        Some(HcsControlResponse::Error { message }) => {
                            guard.kill_and_reap();
                            if Self::is_transient_hvsocket_boot_error(&message)
                                && Instant::now() < boot_deadline
                            {
                                let remaining =
                                    boot_deadline.saturating_duration_since(Instant::now());
                                std::thread::sleep(HCS_BOOT_RETRY_INTERVAL.min(remaining));
                                continue;
                            }
                            let lower = message.to_ascii_lowercase();
                            if lower.contains("is busy") || lower.contains("runtime_id mismatch") {
                                return Err(VmError::LockConflict(message));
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
                        .finish_graceful(Duration::from_millis(25));
                });

                let transport = GuestTransport::new(berth_protocol::StreamMux::new_client(mux_io));
                transport.set_relay_supports_workflow_sync_truncated(relay_supports_truncated);
                transport.set_relay_supports_runtime_bound_shutdown(relay_supports_bound_shutdown);
                Ok(transport)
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
                        expected_runtime_id: (!handle.runtime_id.is_empty())
                            .then(|| handle.runtime_id.clone()),
                    };

                    let (pipe, relay_supports_truncated, relay_supports_bound_shutdown) =
                        block_on_tokio_handle(&rt_handle, async move {
                            loop {
                                let attempt_timeout = rpc_timeout.min(
                                    boot_deadline
                                        .saturating_duration_since(Instant::now())
                                        .max(Duration::from_millis(200)),
                                );
                                let pipe =
                                    open_windows_named_pipe(&pipe_path, attempt_timeout).await?;
                                let (mut pipe_rd, mut pipe_wr) = tokio::io::split(pipe);
                                let attempt = tokio::time::timeout(attempt_timeout, async {
                                    if let Some(ref key) = auth_key {
                                        hcs_client_handshake_async(
                                            &mut pipe_rd,
                                            &mut pipe_wr,
                                            key,
                                        )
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
                                    Some(HcsControlResponse::StreamReady {
                                        vm_id: resp_vm_id,
                                        runtime_id: resp_runtime_id,
                                        features: resp_features,
                                        ..
                                    }) => {
                                        if !resp_vm_id.eq_ignore_ascii_case(&handle.vm_id)
                                            || (!handle.runtime_id.is_empty()
                                                && !resp_runtime_id
                                                    .eq_ignore_ascii_case(&handle.runtime_id))
                                        {
                                            drop((pipe_rd, pipe_wr));
                                            return Err(VmError::LockConflict(format!(
                                                "HCS StreamReady identity mismatch (expected vm_id='{}' runtime_id='{}', got vm_id='{}' runtime_id='{}')",
                                                handle.vm_id,
                                                handle.runtime_id,
                                                resp_vm_id,
                                                resp_runtime_id
                                            )));
                                        }
                                        let relay_supports_truncated = resp_features
                                            .iter()
                                            .any(|f| f == "workflow_sync_truncated");
                                        let relay_supports_bound_shutdown = resp_features
                                            .iter()
                                            .any(|f| f == "runtime_bound_shutdown");
                                        return Ok::<_, VmError>((
                                            pipe_rd.unsplit(pipe_wr),
                                            relay_supports_truncated,
                                            relay_supports_bound_shutdown,
                                        ));
                                    }
                                    Some(HcsControlResponse::Error { message }) => {
                                        drop((pipe_rd, pipe_wr));
                                        if Self::is_transient_hvsocket_boot_error(&message)
                                            && Instant::now() < boot_deadline
                                        {
                                            let remaining = boot_deadline
                                                .saturating_duration_since(Instant::now());
                                            tokio::time::sleep(
                                                HCS_BOOT_RETRY_INTERVAL.min(remaining),
                                            )
                                            .await;
                                            continue;
                                        }
                                        let lower = message.to_ascii_lowercase();
                                        if lower.contains("is busy")
                                            || lower.contains("runtime_id mismatch")
                                        {
                                            return Err(VmError::LockConflict(message));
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

                    let transport =
                        GuestTransport::new(berth_protocol::StreamMux::new_client(pipe));
                    transport.set_relay_supports_workflow_sync_truncated(relay_supports_truncated);
                    transport
                        .set_relay_supports_runtime_bound_shutdown(relay_supports_bound_shutdown);
                    Ok(transport)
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
        fstrim: bool,
        grace: Duration,
    ) -> Result<(), VmError> {
        self.shutdown_graceful_outcome_for_owner(handle, fstrim, grace, None)
            .map(|_| ())
    }

    fn shutdown_graceful_outcome_for_owner(
        &self,
        handle: &VmHandle,
        _fstrim: bool,
        _grace: Duration,
        _session_owner_token: Option<&str>,
    ) -> Result<ShutdownOutcome, VmError> {
        let req = if !handle.runtime_id.trim().is_empty() {
            HcsControlRequest::ShutdownVmBound {
                vm_id: handle.vm_id.clone(),
                force: false,
                persisted_only: false,
                expected_runtime_id: handle.runtime_id.clone(),
            }
        } else {
            HcsControlRequest::ShutdownVm {
                vm_id: handle.vm_id.clone(),
                force: false,
                persisted_only: false,
                expected_runtime_id: None,
            }
        };
        let resp = self.send_control_rpc(&req)?;
        match resp {
            // Fail closed against legacy `berth-vmhost` daemons that omit `forced`:
            // only report `Graceful` when the daemon affirmatively sets `forced == Some(false)`.
            HcsControlResponse::VmStopped { forced, .. } => {
                self.handles
                    .lock()
                    .expect("hcs handles lock poisoned")
                    .remove(&handle.vm_id);
                if forced == Some(false) {
                    Ok(ShutdownOutcome::Graceful)
                } else {
                    Ok(ShutdownOutcome::Forced)
                }
            }
            HcsControlResponse::Error { message } => {
                if message.to_ascii_lowercase().contains("is busy") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message,
                    })
                }
            }
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected ShutdownVm response: {other:?}"),
            }),
        }
    }

    fn cancel_persisted_warm_vm(&self, handle: &VmHandle) -> Result<(), VmError> {
        let resp = self.send_control_rpc(&HcsControlRequest::ShutdownVm {
            vm_id: handle.vm_id.clone(),
            force: false,
            persisted_only: true,
            expected_runtime_id: None,
        })?;
        match resp {
            HcsControlResponse::VmStopped { .. } => Ok(()),
            HcsControlResponse::Error { message } => {
                if message.to_ascii_lowercase().contains("is busy") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message,
                    })
                }
            }
            other => Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("unexpected persisted ShutdownVm response: {other:?}"),
            }),
        }
    }

    fn preflight_shutdown_capability(
        &self,
        handle: &VmHandle,
        _force: bool,
    ) -> Result<(), VmError> {
        // R6 P2-07 / R8 P1-02 / R9 P1-05: Always perform a FRESH capability
        // probe (never trusting a 15-second cached affirmative result!) BEFORE
        // opening transport or issuing guest graceful shutdown, and callers ALSO
        // verify `transport.supports_runtime_bound_shutdown()` bound directly to
        // `StreamReady.features` before sending `ControlMessage::Shutdown`!
        if !handle.runtime_id.trim().is_empty() {
            let Some(cache) = self.probe_vmhost_capabilities_fresh() else {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "failed probing berth-vmhost capabilities before shutting down VM '{}'; refusing partial guest shutdown without confirmed `runtime_bound_shutdown` support",
                        handle.vm_id
                    ),
                });
            };
            if !cache.runtime_bound_shutdown {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "running berth-vmhost daemon does not support runtime-bound shutdown (`runtime_bound_shutdown`) required to safely stop VM '{}'; upgrade berth-vmhost first",
                        handle.vm_id
                    ),
                });
            }
        }
        Ok(())
    }

    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
        // R4 P1-12 / R5 P1-06: ALWAYS require a non-empty `runtime_id` on HCS
        // forced termination and send the distinct `ShutdownVmBound` op so NEITHER
        // legacy pre-8.14.0 daemons NOR missing-RuntimeId inventory races can EVER
        // terminate an unrelated replacement VM!
        let runtime_id = handle.runtime_id.trim();
        if runtime_id.is_empty() {
            return Err(VmError::LockConflict(format!(
                "refusing identity-unbound forced termination for HCS VM '{}' without a verified runtime_id",
                handle.vm_id
            )));
        }
        let req = HcsControlRequest::ShutdownVmBound {
            vm_id: handle.vm_id.clone(),
            force: true,
            persisted_only: false,
            expected_runtime_id: runtime_id.to_string(),
        };
        let resp = self.send_control_rpc(&req)?;
        match resp {
            HcsControlResponse::VmStopped { .. } => {
                self.handles
                    .lock()
                    .expect("hcs handles lock poisoned")
                    .remove(&handle.vm_id);
                Ok(())
            }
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

/// Windows Task Scheduler task name managing persistent `berth-vmhost.exe`.
pub const VMHOST_TASK_NAME: &str = "BerthVmHost";

/// Validated inputs for generating and registering the Windows Scheduled Task
/// that keeps `berth-vmhost.exe` running across reboots and crashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHostServiceConfig {
    pub vmhost_exe_win: String,
    pub pipe_path: String,
    pub owner_sid: String,
    pub auth_key_win: String,
    pub warm_registry_win: String,
    pub log_file_win: String,
    pub working_dir_win: String,
}

/// Live status of the persistent Windows `berth-vmhost` Scheduled Task + daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHostServiceStatus {
    pub supported: bool,
    pub task_name: String,
    #[serde(default)]
    pub task_query_ok: bool,
    pub installed: bool,
    pub task_state: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_task_result: Option<i64>,
    pub vmhost_reachable: bool,
    pub warm_vm: bool,
    #[serde(default)]
    pub multi_session: bool,
    #[serde(default)]
    pub vm_list_ok: bool,
    pub running_warm_vms: usize,
    pub active_sessions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result returned by [`install_vmhost_scheduled_task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHostServiceInstallReport {
    pub task_name: String,
    pub installed: bool,
    pub started: bool,
    pub already_running: bool,
    pub vmhost_reachable: bool,
    pub warm_vm: bool,
    #[serde(default)]
    pub multi_session: bool,
    pub vmhost_exe: String,
    pub owner_sid: String,
    pub pipe_path: String,
    pub auth_key_file: String,
    pub warm_registry: String,
    pub log_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Strictly validates a Windows SID (`S-1-<auth>-<subs...>`) and rejects broad groups.
pub fn validate_windows_sid(sid: &str) -> Result<(), VmError> {
    if sid.len() < 7 || sid.len() > 184 || !sid.is_ascii() {
        return Err(VmError::InvalidConfig(format!(
            "invalid Windows SID '{sid}'"
        )));
    }
    let parts: Vec<&str> = sid.split('-').collect();
    if parts.len() < 4 || parts.len() > 18 || parts[0] != "S" || parts[1] != "1" {
        return Err(VmError::InvalidConfig(format!(
            "invalid Windows SID '{sid}' (expected S-1-<auth>-<subs...>)"
        )));
    }
    let auth: u64 = parts[2]
        .parse()
        .map_err(|_| VmError::InvalidConfig(format!("invalid Windows SID authority in '{sid}'")))?;
    if auth >= (1u64 << 48) {
        return Err(VmError::InvalidConfig(format!(
            "Windows SID authority out of range in '{sid}'"
        )));
    }
    for sub in &parts[3..] {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) || sub.parse::<u32>().is_err()
        {
            return Err(VmError::InvalidConfig(format!(
                "invalid Windows SID sub-authority in '{sid}'"
            )));
        }
    }
    if matches!(sid, "S-1-1-0" | "S-1-5-11" | "S-1-5-7" | "S-1-5-32-545") {
        return Err(VmError::InvalidConfig(format!(
            "broad Windows group SID '{sid}' is forbidden as vmhost owner"
        )));
    }
    Ok(())
}

fn validate_safe_windows_local_path(path: &str, field: &str) -> Result<(), VmError> {
    if path.is_empty()
        || path.len() > 320
        || path.bytes().any(|b| b == 0 || b < 0x20)
        || path.contains('"')
        || path.contains("..")
    {
        return Err(VmError::InvalidConfig(format!(
            "invalid Windows local path for {field}: '{path}'"
        )));
    }
    let bytes = path.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(VmError::InvalidConfig(format!(
            "{field} must be an absolute Windows drive path (e.g. C:\\...): '{path}'"
        )));
    }
    Ok(())
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds the Windows Task Scheduler 1.2 XML definition for `BerthVmHost`:
/// - Triggers on BOTH Windows system boot (`BootTrigger`, +5s delay) AND user
///   logon (`LogonTrigger` for `owner_sid`), with `IgnoreNew` singleton policy.
/// - Runs headless as `NT AUTHORITY\SYSTEM` (`S-1-5-18`, `HighestAvailable`)
///   with `--owner-sid <owner_sid>` so `vmcompute` works pre-logon on Windows
///   Home/Pro + Microsoft Accounts while keeping Named Pipe & VHDX ACLs strictly
///   scoped to `SYSTEM + Administrators + owner_sid`.
/// - Unlimited execution time (`PT0S`), battery-safe, and automatic crash
///   recovery (`RestartOnFailure`: 1 min interval, up to 999 restarts).
pub fn build_vmhost_scheduled_task_xml(cfg: &VmHostServiceConfig) -> Result<String, VmError> {
    validate_local_pipe_path(&cfg.pipe_path)?;
    validate_windows_sid(&cfg.owner_sid)?;
    validate_safe_windows_local_path(&cfg.vmhost_exe_win, "vmhost_exe_win")?;
    validate_safe_windows_local_path(&cfg.auth_key_win, "auth_key_win")?;
    validate_safe_windows_local_path(&cfg.warm_registry_win, "warm_registry_win")?;
    validate_safe_windows_local_path(&cfg.log_file_win, "log_file_win")?;
    validate_safe_windows_local_path(&cfg.working_dir_win, "working_dir_win")?;

    let args = format!(
        "--serve --pipe \"{}\" --owner-sid \"{}\" --auth-key-file \"{}\" --warm-registry \"{}\" --log-file \"{}\"",
        cfg.pipe_path, cfg.owner_sid, cfg.auth_key_win, cfg.warm_registry_win, cfg.log_file_win
    );

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>Berth Windows HCS Micro-VM persistent warm host daemon</Description>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <BootTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <Delay>PT5S</Delay>\r\n\
    </BootTrigger>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <UserId>{owner_sid}</UserId>\r\n\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <UserId>S-1-5-18</UserId>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>true</AllowHardTerminate>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
    <IdleSettings>\r\n\
      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n\
      <RestartOnIdle>false</RestartOnIdle>\r\n\
    </IdleSettings>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>true</Hidden>\r\n\
    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
    <WakeToRun>false</WakeToRun>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
    <Priority>7</Priority>\r\n\
    <RestartOnFailure>\r\n\
      <Interval>PT1M</Interval>\r\n\
      <Count>999</Count>\r\n\
    </RestartOnFailure>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>{command}</Command>\r\n\
      <Arguments>{arguments}</Arguments>\r\n\
      <WorkingDirectory>{working_dir}</WorkingDirectory>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n",
        owner_sid = xml_escape(&cfg.owner_sid),
        command = xml_escape(&cfg.vmhost_exe_win),
        arguments = xml_escape(&args),
        working_dir = xml_escape(&cfg.working_dir_win),
    ))
}

/// Encodes a UTF-8 string into UTF-16LE with BOM (`0xFF, 0xFE`) for Windows `schtasks.exe /XML`.
pub fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.push(0xFF);
    bytes.push(0xFE);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Resolves the current Windows user's SID string via `whoami.exe /user /fo csv /nh`.
pub fn resolve_windows_user_sid() -> Result<String, VmError> {
    if detect_hcs_mode() == HcsExecutionMode::Unsupported {
        return Err(VmError::HostUnsupported {
            backend: BACKEND_NAME,
            reason: "Windows user SID resolution requires Windows or WSL2".into(),
        });
    }
    let output = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!("failed to invoke whoami.exe: {e}"),
        })?;
    if !output.status.success() {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!("whoami.exe exited with {}", output.status),
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let sid = line
        .rsplit(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .to_string();
    validate_windows_sid(&sid)?;
    Ok(sid)
}

fn encode_powershell_command_utf16le_b64(script: &str) -> String {
    use base64::Engine as _;
    let mut raw = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    base64::engine::general_purpose::STANDARD.encode(&raw)
}

/// Registers the `BerthVmHost` Windows Scheduled Task without killing any
/// already-running `berth-vmhost.exe` instance. If `start_if_stopped == true`
/// and `berth-vmhost` is NOT currently reachable, starts the task and waits up to
/// 10s for `Pong` readiness.
///
/// When the caller is not elevated, if `allow_uac_elevation == true` and stdout
/// is interactive, triggers UAC elevation via PowerShell `Start-Process -Verb RunAs`;
/// otherwise returns a clear, copyable Administrator PowerShell command.
pub fn install_vmhost_scheduled_task(
    cfg: &VmHostServiceConfig,
    start_if_stopped: bool,
    allow_uac_elevation: bool,
) -> Result<VmHostServiceInstallReport, VmError> {
    let mode = detect_hcs_mode();
    if mode == HcsExecutionMode::Unsupported {
        return Err(VmError::HostUnsupported {
            backend: BACKEND_NAME,
            reason: "berth-vmhost Scheduled Task is only supported on Windows or WSL2".into(),
        });
    }
    let xml = build_vmhost_scheduled_task_xml(cfg)?;
    let xml_bytes = encode_utf16le_bom(&xml);

    let host_dir = match mode {
        HcsExecutionMode::NativeWindowsPipe => PathBuf::from(&cfg.working_dir_win),
        HcsExecutionMode::Wsl2Bridge => {
            windows_path_to_wsl_mnt(&cfg.working_dir_win).ok_or_else(|| {
                VmError::InvalidConfig(format!(
                    "cannot map working_dir_win '{}' to WSL2 path",
                    cfg.working_dir_win
                ))
            })?
        }
        HcsExecutionMode::Unsupported => unreachable!(),
    };
    std::fs::create_dir_all(&host_dir)?;
    let tmp_xml_name = format!(
        ".berth-vmhost-task-{}-{}.xml",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_xml_host_path = host_dir.join(&tmp_xml_name);
    let tmp_xml_win_path = format!(
        "{}\\{tmp_xml_name}",
        cfg.working_dir_win.trim_end_matches(['\\', '/'])
    );
    std::fs::write(&tmp_xml_host_path, &xml_bytes)?;

    let auth_key_host_path = match mode {
        HcsExecutionMode::NativeWindowsPipe => PathBuf::from(&cfg.auth_key_win),
        HcsExecutionMode::Wsl2Bridge => windows_path_to_wsl_mnt(&cfg.auth_key_win)
            .unwrap_or_else(|| PathBuf::from(&cfg.auth_key_win)),
        HcsExecutionMode::Unsupported => unreachable!(),
    };
    let probe_hcs = HcsBackend::new(HcsConfig {
        pipe_path: cfg.pipe_path.clone(),
        auth_key_file: Some(auth_key_host_path),
        ..HcsConfig::default()
    });
    let initial_probe = probe_hcs.probe_vmhost_capabilities();
    let already_running = initial_probe.is_some();

    // Validate & promote any staged `berth-vmhost.exe.new` (and sibling `berth-bridge.exe.new`)
    // left by a live-safe installer upgrade when no daemon is running; strictly verify
    // `--warm-registry` support BEFORE promoting or registering the Scheduled Task.
    let verify_vmhost_supports_warm_flags = |candidate: &Path| -> Result<(), VmError> {
        let help_out = Command::new(candidate)
            .arg("--help")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: format!(
                    "failed invoking `'{}' --help` to verify v8.9.0+ warm-VM flag support: {e}",
                    candidate.display()
                ),
            })?;
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&help_out.stdout),
            String::from_utf8_lossy(&help_out.stderr)
        );
        if !combined.contains("--warm-registry") {
            return Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: format!(
                    "'{}' does not support `--warm-registry` (upgrade berth-vmhost.exe to v8.9.0+ before running `berth vm service install`)",
                    candidate.display()
                ),
            });
        }
        Ok(())
    };

    let vmhost_host_path = match mode {
        HcsExecutionMode::NativeWindowsPipe => Some(PathBuf::from(&cfg.vmhost_exe_win)),
        HcsExecutionMode::Wsl2Bridge => windows_path_to_wsl_mnt(&cfg.vmhost_exe_win),
        HcsExecutionMode::Unsupported => None,
    };
    if let Some(ref exe_path) = vmhost_host_path {
        let staged_new = PathBuf::from(format!("{}.new", exe_path.display()));
        let bin_dir_opt = exe_path.parent();
        let bridge_exe_opt = bin_dir_opt.map(|d| d.join("berth-bridge.exe"));
        let bridge_new_opt = bin_dir_opt.map(|d| d.join("berth-bridge.exe.new"));
        let has_staged_vmhost = staged_new.is_file();
        let has_staged_bridge = bridge_new_opt.as_ref().is_some_and(|p| p.is_file());

        if has_staged_vmhost
            && already_running
            && !initial_probe.as_ref().is_some_and(|p| p.warm_vm)
        {
            let _ = std::fs::remove_file(&tmp_xml_host_path);
            return Err(VmError::LockConflict(format!(
                "a legacy berth-vmhost.exe (without warm_vm) is still running and locks '{}', while '{}' is staged; close active sessions, stop the legacy berth-vmhost.exe, and re-run `berth vm service install` to auto-promote and register {VMHOST_TASK_NAME}",
                exe_path.display(),
                staged_new.display()
            )));
        }

        // Validate BOTH staged binaries BEFORE mutating either live executable,
        // and roll back BOTH together if either replacement fails so we never
        // leave a mismatched host/bridge pair!
        if !already_running && (has_staged_vmhost || has_staged_bridge) {
            if has_staged_vmhost && let Err(err) = verify_vmhost_supports_warm_flags(&staged_new) {
                let _ = std::fs::remove_file(&tmp_xml_host_path);
                return Err(err);
            }
            if has_staged_bridge && let Some(ref bridge_new) = bridge_new_opt {
                let bridge_help = Command::new(bridge_new)
                    .arg("--help")
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_xml_host_path);
                        VmError::HostUnsupported {
                            backend: BACKEND_NAME,
                            reason: format!(
                                "failed validating staged '{}' (--help): {e}",
                                bridge_new.display()
                            ),
                        }
                    })?;
                let bridge_text = format!(
                    "{} {}",
                    String::from_utf8_lossy(&bridge_help.stdout),
                    String::from_utf8_lossy(&bridge_help.stderr)
                );
                if !bridge_help.status.success() || !bridge_text.contains("--pipe") {
                    let _ = std::fs::remove_file(&tmp_xml_host_path);
                    return Err(VmError::HostUnsupported {
                        backend: BACKEND_NAME,
                        reason: format!(
                            "staged '{}' failed --help validation (missing `--pipe` or non-zero exit)",
                            bridge_new.display()
                        ),
                    });
                }
            }

            let host_bak = PathBuf::from(format!("{}.bak", exe_path.display()));
            let mut host_promoted = false;
            let mut host_had_orig = false;
            if has_staged_vmhost {
                let _ = std::fs::remove_file(&host_bak);
                if exe_path.is_file() {
                    host_had_orig = true;
                    std::fs::rename(exe_path, &host_bak).map_err(|e| {
                        let _ = std::fs::remove_file(&tmp_xml_host_path);
                        VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!(
                                "failed backing up '{}' before promoting staged host: {e}",
                                exe_path.display()
                            ),
                        }
                    })?;
                }
                if let Err(err) = std::fs::rename(&staged_new, exe_path) {
                    if host_had_orig && host_bak.is_file() && !exe_path.is_file() {
                        let _ = std::fs::rename(&host_bak, exe_path);
                    }
                    let _ = std::fs::remove_file(&tmp_xml_host_path);
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: format!(
                            "failed promoting staged '{}' -> '{}': {err}",
                            staged_new.display(),
                            exe_path.display()
                        ),
                    });
                }
                host_promoted = true;
            }

            let rollback_host = || {
                if host_promoted {
                    let _ = std::fs::rename(exe_path, &staged_new);
                    if host_had_orig && host_bak.is_file() && !exe_path.is_file() {
                        let _ = std::fs::rename(&host_bak, exe_path);
                    }
                }
            };

            if has_staged_bridge
                && let (Some(bridge_exe), Some(bridge_new)) = (&bridge_exe_opt, &bridge_new_opt)
            {
                let bridge_bak = bridge_exe.with_file_name("berth-bridge.exe.bak");
                let _ = std::fs::remove_file(&bridge_bak);
                let mut bridge_had_orig = false;
                if bridge_exe.is_file() {
                    bridge_had_orig = true;
                    if let Err(e) = std::fs::rename(bridge_exe, &bridge_bak) {
                        rollback_host();
                        let _ = std::fs::remove_file(&tmp_xml_host_path);
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!(
                                "failed backing up '{}' before promoting staged bridge: {e}",
                                bridge_exe.display()
                            ),
                        });
                    }
                }
                if let Err(err) = std::fs::rename(bridge_new, bridge_exe) {
                    if bridge_had_orig && bridge_bak.is_file() && !bridge_exe.is_file() {
                        let _ = std::fs::rename(&bridge_bak, bridge_exe);
                    }
                    rollback_host();
                    let _ = std::fs::remove_file(&tmp_xml_host_path);
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: format!(
                            "failed promoting staged '{}' -> '{}': {err}",
                            bridge_new.display(),
                            bridge_exe.display()
                        ),
                    });
                }
            }
        }
        // Promote any staged CLI binaries (`berth.exe.new`, `bh.exe.new`) when
        // idle and record a clear warning if a running CLI still locks them.
        if !already_running && let Some(bin_dir) = bin_dir_opt {
            for name in ["berth.exe", "bh.exe"] {
                let dst = bin_dir.join(name);
                let new_p = bin_dir.join(format!("{name}.new"));
                if new_p.is_file()
                    && Command::new(&new_p)
                        .arg("--version")
                        .stdin(Stdio::null())
                        .output()
                        .is_ok_and(|o| o.status.success())
                    && let Err(err) = std::fs::rename(&new_p, &dst)
                {
                    tracing::warn!(
                        src = %new_p.display(),
                        dst = %dst.display(),
                        error = %err,
                        "deferred Windows CLI binary could not be promoted yet (still in use); close running berth/bh terminals and re-run installer"
                    );
                }
            }
        }
        if !exe_path.is_file() {
            let _ = std::fs::remove_file(&tmp_xml_host_path);
            return Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: format!("berth-vmhost.exe not found at '{}'", cfg.vmhost_exe_win),
            });
        }
        if let Err(err) = verify_vmhost_supports_warm_flags(exe_path) {
            let _ = std::fs::remove_file(&tmp_xml_host_path);
            return Err(err);
        }
    }

    let mut started = false;
    let mut started_via_uac = false;

    let create_out = Command::new("schtasks.exe")
        .args([
            "/Create",
            "/TN",
            VMHOST_TASK_NAME,
            "/XML",
            &tmp_xml_win_path,
            "/F",
        ])
        .stdin(Stdio::null())
        .output();

    let out = match create_out {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_xml_host_path);
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("failed to invoke schtasks.exe /Create: {e}"),
            });
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let combined = format!("{} {}", stderr.trim(), stdout.trim());
        let access_denied = {
            let low = combined.to_ascii_lowercase();
            low.contains("access is denied")
                || low.contains("privilege")
                || low.contains("elevat")
                || low.contains("拒绝访问")
        };

        let mut elevated_ok = false;
        if access_denied && allow_uac_elevation {
            let escaped_xml = tmp_xml_win_path.replace('\'', "''");
            let should_run = !already_running && start_if_stopped;
            let inner_cmd = if should_run {
                format!(
                    "& schtasks.exe /Create /TN '{VMHOST_TASK_NAME}' /XML '{escaped_xml}' /F; \
                     if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}; \
                     & schtasks.exe /Run /TN '{VMHOST_TASK_NAME}'; exit $LASTEXITCODE"
                )
            } else {
                format!(
                    "& schtasks.exe /Create /TN '{VMHOST_TASK_NAME}' /XML '{escaped_xml}' /F; exit $LASTEXITCODE"
                )
            };
            let inner_encoded = encode_powershell_command_utf16le_b64(&inner_cmd);
            let uac_script = format!(
                "$p = Start-Process -FilePath 'powershell.exe' \
                 -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','{inner_encoded}') \
                 -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
            );
            let encoded = encode_powershell_command_utf16le_b64(&uac_script);
            if let Ok(uac_out) = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
                .stdin(Stdio::null())
                .output()
                && uac_out.status.success()
            {
                elevated_ok = true;
                if should_run {
                    started = true;
                    started_via_uac = true;
                }
            }
        }

        if !elevated_ok {
            if access_denied {
                // Keep a deterministic XML copy so the operator can run one copyable elevated command.
                let manual_xml_host = host_dir.join("berth-vmhost-task.xml");
                let manual_xml_win = format!(
                    "{}\\berth-vmhost-task.xml",
                    cfg.working_dir_win.trim_end_matches(['\\', '/'])
                );
                let _ = std::fs::write(&manual_xml_host, &xml_bytes);
                let _ = std::fs::remove_file(&tmp_xml_host_path);
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "Administrator privileges required to register Windows Scheduled Task '{VMHOST_TASK_NAME}'. \
                         Run in an elevated Administrator PowerShell:\n  \
                         schtasks /Create /TN {VMHOST_TASK_NAME} /XML \"{manual_xml_win}\" /F; schtasks /Run /TN {VMHOST_TASK_NAME}"
                    ),
                });
            }
            let _ = std::fs::remove_file(&tmp_xml_host_path);
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "schtasks.exe /Create /TN {VMHOST_TASK_NAME} failed ({}): {}",
                    out.status,
                    combined.trim()
                ),
            });
        }
    }
    let _ = std::fs::remove_file(&tmp_xml_host_path);

    let mut warning = None;
    let mut final_probe = initial_probe;

    if !already_running && start_if_stopped {
        if !started_via_uac {
            let run_out = Command::new("schtasks.exe")
                .args(["/Run", "/TN", VMHOST_TASK_NAME])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!("failed to invoke schtasks.exe /Run: {e}"),
                })?;
            if run_out.status.success() {
                started = true;
            } else {
                let stderr = String::from_utf8_lossy(&run_out.stderr);
                warning = Some(format!(
                    "Scheduled Task '{VMHOST_TASK_NAME}' registered, but /Run failed: {}",
                    stderr.trim()
                ));
            }
        }
        if started {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Some(p) = probe_hcs.probe_vmhost_capabilities() {
                    final_probe = Some(p);
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if final_probe.is_none() {
                warning = Some(format!(
                    "Scheduled Task '{VMHOST_TASK_NAME}' was started, but berth-vmhost did not answer Ping within 10s; inspect {}",
                    cfg.log_file_win
                ));
            }
        }
    }

    Ok(VmHostServiceInstallReport {
        task_name: VMHOST_TASK_NAME.to_string(),
        installed: true,
        started,
        already_running,
        vmhost_reachable: final_probe.is_some(),
        warm_vm: final_probe.as_ref().is_some_and(|p| p.warm_vm),
        multi_session: final_probe.as_ref().is_some_and(|p| p.multi_session),
        vmhost_exe: cfg.vmhost_exe_win.clone(),
        owner_sid: cfg.owner_sid.clone(),
        pipe_path: cfg.pipe_path.clone(),
        auth_key_file: cfg.auth_key_win.clone(),
        warm_registry: cfg.warm_registry_win.clone(),
        log_file: cfg.log_file_win.clone(),
        warning,
    })
}

/// Removes the `BerthVmHost` Windows Scheduled Task, refusing if active VM
/// sessions are connected unless `force == true`.
pub fn uninstall_vmhost_scheduled_task(
    hcs: &HcsBackend,
    force: bool,
    allow_uac_elevation: bool,
) -> Result<(), VmError> {
    if detect_hcs_mode() == HcsExecutionMode::Unsupported {
        return Err(VmError::HostUnsupported {
            backend: BACKEND_NAME,
            reason: "berth-vmhost Scheduled Task is only supported on Windows or WSL2".into(),
        });
    }
    let mut quiesced_daemon = false;
    if !force {
        // Keep non-forced uninstall on the authoritative PowerShell query so
        // ObjectNotFound vs AccessDenied classification never relies on schtasks heuristics.
        let svc_status = query_vmhost_service_status_with_mode(hcs, false);
        if !svc_status.task_query_ok {
            return Err(VmError::LockConflict(format!(
                "refusing to uninstall {VMHOST_TASK_NAME}: failed querying Windows Scheduled Task state ({}); pass --force to override",
                svc_status
                    .detail
                    .as_deref()
                    .unwrap_or("unknown query failure")
            )));
        }
        if svc_status.vmhost_reachable {
            if !svc_status.warm_vm {
                return Err(VmError::LockConflict(format!(
                    "refusing to uninstall {VMHOST_TASK_NAME}: running berth-vmhost does not advertise warm_vm so zero active sessions cannot be confirmed; close sessions or pass --force"
                )));
            }
            // Atomically quiesce new admissions and drain in-flight boots
            // BEFORE terminating the task; on transport timeout/error, best-effort
            // resume admissions so a slow pre-warm cannot leave the daemon wedged.
            if let Err(err) = hcs.quiesce(true) {
                if !matches!(err, VmError::LockConflict(_)) {
                    let _ = hcs.quiesce(false);
                }
                return Err(err);
            }
            quiesced_daemon = true;
            let all_warm = hcs.list_warm_vms_info().map_err(|err| {
                let _ = hcs.quiesce(false);
                VmError::LockConflict(format!(
                    "refusing to uninstall {VMHOST_TASK_NAME}: failed checking active sessions ({err}); pass --force to override"
                ))
            })?;
            let active: usize = all_warm.iter().map(|m| m.active_connections).sum();
            if active > 0 {
                let _ = hcs.quiesce(false);
                return Err(VmError::LockConflict(format!(
                    "refusing to uninstall {VMHOST_TASK_NAME} while {active} active Micro-VM session(s) are connected; close sessions or pass --force"
                )));
            }
            let running: Vec<&str> = all_warm
                .iter()
                .filter(|m| {
                    m.state.eq_ignore_ascii_case("Running")
                        || m.state.eq_ignore_ascii_case("Prewarming")
                        || !m.activity_known
                })
                .map(|m| m.vm_id.as_str())
                .collect();
            if !running.is_empty() {
                let _ = hcs.quiesce(false);
                return Err(VmError::LockConflict(format!(
                    "refusing non-forced uninstall of {VMHOST_TASK_NAME} while warm VM(s) [{}] are running; run `berth vm stop --all` first for guest-confirmed shutdown/fstrim, or pass --force",
                    running.join(", ")
                )));
            }
        } else if svc_status.task_state.eq_ignore_ascii_case("Running") {
            return Err(VmError::LockConflict(format!(
                "refusing to uninstall {VMHOST_TASK_NAME}: task is Running but berth-vmhost is unreachable so zero active sessions cannot be confirmed; pass --force to override"
            )));
        }
    }
    let rollback_quiesce = || {
        if quiesced_daemon {
            let _ = hcs.quiesce(false);
        }
    };
    let end_out = Command::new("schtasks.exe")
        .args(["/End", "/TN", VMHOST_TASK_NAME])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            rollback_quiesce();
            VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("failed to invoke schtasks.exe /End: {e}"),
            }
        })?;
    let end_combined = format!(
        "{} {}",
        String::from_utf8_lossy(&end_out.stderr).trim(),
        String::from_utf8_lossy(&end_out.stdout).trim()
    );
    let end_low = end_combined.to_ascii_lowercase();
    let end_access_denied = end_low.contains("access is denied")
        || end_low.contains("privilege")
        || end_low.contains("elevat")
        || end_low.contains("拒绝访问");
    let end_benign = end_out.status.success()
        || end_low.contains("not currently running")
        || end_low.contains("cannot find")
        || end_low.contains("does not exist");
    if !end_benign && !end_access_denied {
        rollback_quiesce();
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "schtasks.exe /End /TN {VMHOST_TASK_NAME} failed ({}): {}",
                end_out.status,
                end_combined.trim()
            ),
        });
    }
    let del_out = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", VMHOST_TASK_NAME, "/F"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            rollback_quiesce();
            VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("failed to invoke schtasks.exe /Delete: {e}"),
            }
        })?;
    if !del_out.status.success() || end_access_denied {
        let stderr = String::from_utf8_lossy(&del_out.stderr);
        let stdout = String::from_utf8_lossy(&del_out.stdout);
        let combined = format!("{} {}", stderr.trim(), stdout.trim());
        let access_denied = end_access_denied || {
            let low = combined.to_ascii_lowercase();
            low.contains("access is denied")
                || low.contains("privilege")
                || low.contains("elevat")
                || low.contains("拒绝访问")
        };
        if access_denied && allow_uac_elevation {
            let inner_cmd = format!(
                "try {{ \
                   $t = Get-ScheduledTask -TaskName '{VMHOST_TASK_NAME}' -ErrorAction Stop; \
                   if ($t.State -eq 'Running') {{ \
                     & schtasks.exe /End /TN '{VMHOST_TASK_NAME}'; \
                     if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }} \
                   }} \
                 }} catch {{ \
                   if ($_.CategoryInfo.Category -ne 'ObjectNotFound' -and $_.Exception.Message -notmatch 'No MSFT_ScheduledTask|cannot find') {{ \
                     Write-Error $_; exit 1 \
                   }} \
                 }}; \
                 & schtasks.exe /Delete /TN '{VMHOST_TASK_NAME}' /F; exit $LASTEXITCODE"
            );
            let inner_encoded = encode_powershell_command_utf16le_b64(&inner_cmd);
            let uac_script = format!(
                "$p = Start-Process -FilePath 'powershell.exe' \
                 -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','{inner_encoded}') \
                 -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
            );
            let encoded = encode_powershell_command_utf16le_b64(&uac_script);
            if let Ok(uac_out) = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
                .stdin(Stdio::null())
                .output()
                && uac_out.status.success()
            {
                // If an independently launched daemon survived deleting the task,
                // resume admissions so it is never left permanently quiesced.
                if quiesced_daemon && hcs.probe_vmhost_capabilities().is_some() {
                    let _ = hcs.quiesce(false);
                }
                return Ok(());
            }
        }
        rollback_quiesce();
        if access_denied {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "Administrator privileges required to remove Windows Scheduled Task '{VMHOST_TASK_NAME}'. \
                     Run in an elevated Administrator PowerShell:\n  \
                     schtasks /End /TN {VMHOST_TASK_NAME}; schtasks /Delete /TN {VMHOST_TASK_NAME} /F"
                ),
            });
        }
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "schtasks.exe /Delete /TN {VMHOST_TASK_NAME} failed ({}): {}",
                del_out.status,
                combined.trim()
            ),
        });
    }
    // If an independently launched berth-vmhost daemon survived deleting an
    // already-stopped Scheduled Task, resume its admissions cleanly.
    if quiesced_daemon && hcs.probe_vmhost_capabilities().is_some() {
        let _ = hcs.quiesce(false);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedScheduledTaskInfo {
    task_state: String,
    enabled: bool,
    last_run_time: Option<String>,
    last_task_result: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DateOrder {
    Dmy,
    Mdy,
    Ymd,
}

fn parse_windows_short_date_order(pattern: &str) -> Option<DateOrder> {
    let lower = pattern.trim().to_ascii_lowercase();
    let d_pos = lower.find('d')?;
    let m_pos = lower.find('m')?;
    let y_pos = lower.find('y')?;
    if y_pos < m_pos && m_pos < d_pos {
        Some(DateOrder::Ymd)
    } else if d_pos < m_pos && m_pos < y_pos {
        Some(DateOrder::Dmy)
    } else if m_pos < d_pos && d_pos < y_pos {
        Some(DateOrder::Mdy)
    } else {
        None
    }
}

fn query_windows_short_date_order() -> Option<DateOrder> {
    static CACHED: OnceLock<Option<DateOrder>> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let output = Command::new("reg.exe")
            .args([
                "query",
                r"HKCU\Control Panel\International",
                "/v",
                "sShortDate",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = std::str::from_utf8(&output.stdout).ok()?;
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("sShortDate") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 2 {
                    return parse_windows_short_date_order(parts[parts.len() - 1]);
                }
            }
        }
        None
    })
}

fn parse_reg_dword_value(raw: &str) -> Option<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u32>().ok()
    }
}

/// Parses `reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation`
/// and returns a fixed UTC offset ONLY when Windows has NO active DST transitions
/// (both `StandardStart` and `DaylightStart` are 16-byte all-zero `SYSTEMTIME`
/// blobs, OR `DynamicDaylightTimeDisabled != 0` with `ActiveTimeBias == Bias + StandardBias`).
///
/// Whenever Windows observes DST (or any registry field is missing/unparseable),
/// returns `None` so WSL2 falls back to PowerShell's authoritative Windows TZ
/// conversion rather than risking historical cross-DST offset drift.
fn parse_windows_fixed_timezone_offset(stdout: &str) -> Option<FixedOffset> {
    let mut bias: Option<i32> = None;
    let mut standard_bias: Option<i32> = None;
    let mut active_bias: Option<i32> = None;
    let mut standard_start_zero: Option<bool> = None;
    let mut daylight_start_zero: Option<bool> = None;
    let mut dynamic_dst_disabled: Option<u32> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let key = parts[0];
        let val = *parts.last()?;
        match key {
            "Bias" => bias = parse_reg_dword_value(val).map(|v| v as i32),
            "StandardBias" => standard_bias = parse_reg_dword_value(val).map(|v| v as i32),
            "ActiveTimeBias" => active_bias = parse_reg_dword_value(val).map(|v| v as i32),
            "DynamicDaylightTimeDisabled" => dynamic_dst_disabled = parse_reg_dword_value(val),
            "StandardStart" => {
                standard_start_zero = Some(val.len() == 32 && val.bytes().all(|b| b == b'0'));
            }
            "DaylightStart" => {
                daylight_start_zero = Some(val.len() == 32 && val.bytes().all(|b| b == b'0'));
            }
            _ => {}
        }
    }

    let active_minutes = active_bias?;
    let bias_minutes = bias?;
    let standard_minutes = standard_bias?;
    // Require `ActiveTimeBias == Bias + StandardBias` in EVERY accepted branch
    // so contradictory or partially corrupt registry data always falls back to PowerShell.
    if bias_minutes.checked_add(standard_minutes) != Some(active_minutes) {
        return None;
    }
    let no_dst_transitions = standard_start_zero == Some(true) && daylight_start_zero == Some(true);
    let dst_explicitly_disabled = dynamic_dst_disabled.is_some_and(|v| v != 0);
    if !no_dst_transitions && !dst_explicitly_disabled {
        return None;
    }

    // Windows ActiveTimeBias is signed minutes such that UTC = local + bias,
    // so local UTC offset seconds = -bias * 60.
    let offset_secs = active_minutes.checked_neg()?.checked_mul(60)?;
    FixedOffset::east_opt(offset_secs)
}

fn query_windows_fixed_timezone_offset() -> Option<FixedOffset> {
    static CACHED: OnceLock<Option<FixedOffset>> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let output = Command::new("reg.exe")
            .args([
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = std::str::from_utf8(&output.stdout).ok()?;
        parse_windows_fixed_timezone_offset(stdout)
    })
}

/// Parses a `schtasks.exe` `Last Run Time` cell into RFC3339 (matching PowerShell
/// `ToString('o')` with the `Year > 1999` filter). Returns `Err(())` whenever
/// the timestamp is blank/malformed, date ordering is ambiguous, or DST conversion
/// is ambiguous so callers fall back to PowerShell.
fn parse_schtasks_last_run_time(
    raw: &str,
    date_order: Option<DateOrder>,
    fixed_windows_offset: Option<FixedOffset>,
) -> Result<Option<String>, ()> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("N/A") {
        return Ok(None);
    }
    if trimmed.is_empty() {
        return Err(());
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() < 2 || tokens.len() > 3 {
        return Err(());
    }
    let date_part = tokens[0];
    let time_part = tokens[1];
    let meridiem = tokens.get(2).copied();

    let sep = if date_part.contains('/') {
        '/'
    } else if date_part.contains('-') {
        '-'
    } else if date_part.contains('.') {
        '.'
    } else {
        return Err(());
    };
    let d_parts: Vec<&str> = date_part.split(sep).collect();
    if d_parts.len() != 3 {
        return Err(());
    }
    let a: u32 = d_parts[0].parse().map_err(|_| ())?;
    let b: u32 = d_parts[1].parse().map_err(|_| ())?;
    let c: u32 = d_parts[2].parse().map_err(|_| ())?;

    let (year, month, day) = if d_parts[0].len() == 4 {
        (a as i32, b, c)
    } else if d_parts[2].len() == 4 {
        match date_order {
            Some(DateOrder::Dmy) => (c as i32, b, a),
            Some(DateOrder::Mdy) => (c as i32, a, b),
            Some(DateOrder::Ymd) => return Err(()),
            None => {
                // Only unambiguous without locale when one component exceeds 12.
                if a > 12 && b <= 12 {
                    (c as i32, b, a)
                } else if b > 12 && a <= 12 {
                    (c as i32, a, b)
                } else {
                    return Err(());
                }
            }
        }
    } else {
        return Err(());
    };

    // Validate full date AND time BEFORE applying the `year <= 1999` sentinel filter
    // so malformed pre-2000 timestamps never silently produce `Ok(None)`.
    let date = NaiveDate::from_ymd_opt(year, month, day).ok_or(())?;

    let t_parts: Vec<&str> = time_part.split(':').collect();
    if t_parts.len() != 3 {
        return Err(());
    }
    let mut hour: u32 = t_parts[0].parse().map_err(|_| ())?;
    let minute: u32 = t_parts[1].parse().map_err(|_| ())?;
    let second: u32 = t_parts[2].parse().map_err(|_| ())?;

    if let Some(m) = meridiem {
        if m.eq_ignore_ascii_case("am") {
            if hour == 0 || hour > 12 {
                return Err(());
            }
            if hour == 12 {
                hour = 0;
            }
        } else if m.eq_ignore_ascii_case("pm") {
            if hour == 0 || hour > 12 {
                return Err(());
            }
            if hour < 12 {
                hour += 12;
            }
        } else {
            return Err(());
        }
    }

    let time = NaiveTime::from_hms_opt(hour, minute, second).ok_or(())?;
    if year <= 1999 {
        return Ok(None);
    }
    let naive = NaiveDateTime::new(date, time);
    if let Some(fixed_offset) = fixed_windows_offset {
        let dt = fixed_offset
            .from_local_datetime(&naive)
            .single()
            .ok_or(())?;
        return Ok(Some(dt.to_rfc3339()));
    }
    // Native Windows path: require unambiguous single local-time resolution
    // (fall back to PowerShell on DST ambiguity).
    let local_dt = Local.from_local_datetime(&naive).single().ok_or(())?;
    Ok(Some(local_dt.to_rfc3339()))
}

/// Strictly parses English `schtasks.exe /Query /TN \BerthVmHost /FO LIST /V` output.
/// Inspects ALL task blocks and rejects ANY missing/localized field, duplicate
/// conflicting field within a block, conflicting multi-trigger blocks, mismatched
/// task identity, or ambiguous date/timezone so the caller cleanly falls back to
/// PowerShell `Get-ScheduledTask`.
fn parse_schtasks_list_output(
    stdout: &str,
    expected_task_name: &str,
    date_order: Option<DateOrder>,
    fixed_windows_offset: Option<FixedOffset>,
) -> Option<ParsedScheduledTaskInfo> {
    let expected_fq = format!(r"\{expected_task_name}");

    let mut parsed_blocks: Vec<ParsedScheduledTaskInfo> = Vec::new();
    let mut in_block = false;
    let mut task_name_seen: Option<String> = None;
    let mut status_seen: Option<String> = None;
    let mut last_run_seen: Option<String> = None;
    let mut last_result_seen: Option<i64> = None;
    let mut scheduled_state_seen: Option<bool> = None;

    let finalize_block = |task_name_seen: &mut Option<String>,
                          status_seen: &mut Option<String>,
                          last_run_seen: &mut Option<String>,
                          last_result_seen: &mut Option<i64>,
                          scheduled_state_seen: &mut Option<bool>|
     -> Option<ParsedScheduledTaskInfo> {
        let task_name = task_name_seen.take()?;
        if !task_name.eq_ignore_ascii_case(&expected_fq)
            && !task_name.eq_ignore_ascii_case(expected_task_name)
        {
            return None;
        }
        let task_state = status_seen.take()?;
        let enabled = scheduled_state_seen.take()?;
        let last_run_raw = last_run_seen.take()?;
        let last_run_time =
            parse_schtasks_last_run_time(&last_run_raw, date_order, fixed_windows_offset).ok()?;
        let last_task_result = Some(last_result_seen.take()?);
        Some(ParsedScheduledTaskInfo {
            task_state,
            enabled,
            last_run_time,
            last_task_result,
        })
    };

    for raw_line in stdout.lines().chain(std::iter::once("")) {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            if in_block {
                let block = finalize_block(
                    &mut task_name_seen,
                    &mut status_seen,
                    &mut last_run_seen,
                    &mut last_result_seen,
                    &mut scheduled_state_seen,
                )?;
                parsed_blocks.push(block);
                in_block = false;
            }
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once(':') else {
            continue;
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        if key == "Folder" {
            // Top-level folder banner preceding task blocks (not a task block itself).
            continue;
        }
        in_block = true;
        match key {
            "TaskName" => {
                if let Some(ref prev) = task_name_seen {
                    if !prev.eq_ignore_ascii_case(val) {
                        return None;
                    }
                } else {
                    task_name_seen = Some(val.to_string());
                }
            }
            "Status" => {
                let canonical = match val {
                    "Running" => "Running",
                    "Ready" => "Ready",
                    "Disabled" => "Disabled",
                    "Queued" => "Queued",
                    _ => return None,
                };
                if let Some(ref prev) = status_seen {
                    if prev != canonical {
                        return None;
                    }
                } else {
                    status_seen = Some(canonical.to_string());
                }
            }
            "Last Run Time" => {
                if let Some(ref prev) = last_run_seen {
                    if prev != val {
                        return None;
                    }
                } else {
                    last_run_seen = Some(val.to_string());
                }
            }
            "Last Result" => {
                let parsed = val.parse::<i64>().ok()?;
                if let Some(prev) = last_result_seen {
                    if prev != parsed {
                        return None;
                    }
                } else {
                    last_result_seen = Some(parsed);
                }
            }
            "Scheduled Task State" => {
                let en = match val {
                    "Enabled" => true,
                    "Disabled" => false,
                    _ => return None,
                };
                if let Some(prev) = scheduled_state_seen {
                    if prev != en {
                        return None;
                    }
                } else {
                    scheduled_state_seen = Some(en);
                }
            }
            _ => {}
        }
    }

    let first = parsed_blocks.first()?.clone();
    if parsed_blocks.iter().skip(1).any(|b| b != &first) {
        return None;
    }
    Some(first)
}

fn try_query_scheduled_task_fast() -> Option<ParsedScheduledTaskInfo> {
    let task_fq = format!(r"\{VMHOST_TASK_NAME}");
    let out = Command::new("schtasks.exe")
        .args(["/Query", "/TN", &task_fq, "/FO", "LIST", "/V"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = std::str::from_utf8(&out.stdout).ok()?;
    let fixed_offset = if detect_wsl2() {
        // Under WSL2, only use the fast parser when Windows is provably on a
        // fixed-offset timezone (no DST transitions); on DST-observing Windows
        // timezones, fall back to PowerShell `ToString('o')` so historical
        // timestamps are converted using Windows's own authoritative TZ rules.
        Some(query_windows_fixed_timezone_offset()?)
    } else {
        None
    };
    // Try unambiguous parsing first; only invoke `reg.exe` for sShortDate if needed.
    if let Some(parsed) = parse_schtasks_list_output(stdout, VMHOST_TASK_NAME, None, fixed_offset) {
        return Some(parsed);
    }
    let date_order = query_windows_short_date_order()?;
    parse_schtasks_list_output(stdout, VMHOST_TASK_NAME, Some(date_order), fixed_offset)
}

/// Queries the Windows Scheduled Task `BerthVmHost` plus live `berth-vmhost`
/// reachability and warm VM counts (strictly read-only).
pub fn query_vmhost_service_status(hcs: &HcsBackend) -> VmHostServiceStatus {
    query_vmhost_service_status_with_mode(hcs, true)
}

fn query_vmhost_service_status_with_mode(
    hcs: &HcsBackend,
    allow_fast_schtasks: bool,
) -> VmHostServiceStatus {
    if hcs.execution_mode() == HcsExecutionMode::Unsupported {
        return VmHostServiceStatus {
            supported: false,
            task_name: VMHOST_TASK_NAME.to_string(),
            task_query_ok: false,
            installed: false,
            task_state: "Unsupported".to_string(),
            enabled: false,
            last_run_time: None,
            last_task_result: None,
            vmhost_reachable: false,
            warm_vm: false,
            multi_session: false,
            vm_list_ok: false,
            running_warm_vms: 0,
            active_sessions: 0,
            owner_sid: None,
            detail: Some("Windows Scheduled Task applies to Windows/WSL2 HCS hosts only".into()),
        };
    }

    let mut task_query_ok = false;
    let mut installed = false;
    let mut task_state = "Unknown".to_string();
    let mut enabled = false;
    let mut last_run_time = None;
    let mut last_task_result = None;
    let mut detail = None;

    if allow_fast_schtasks && let Some(fast) = try_query_scheduled_task_fast() {
        task_query_ok = true;
        installed = true;
        task_state = fast.task_state;
        enabled = fast.enabled;
        last_run_time = fast.last_run_time;
        last_task_result = fast.last_task_result;
    } else {
        // Authoritative PowerShell fallback: uses `-ErrorAction Stop` inside `try/catch`
        // so genuine Task Scheduler or access errors are NEVER conflated with
        // `ObjectNotFound` (`installed=false`) across any Windows locale.
        let script = format!(
            "try {{ \
               $t = Get-ScheduledTask -TaskName '{VMHOST_TASK_NAME}' -ErrorAction Stop; \
               $info = $null; \
               try {{ $info = Get-ScheduledTaskInfo -TaskName '{VMHOST_TASK_NAME}' -ErrorAction Stop }} catch {{ }}; \
               ConvertTo-Json @{{ \
                 query_ok = $true; \
                 installed = $true; \
                 state = $t.State.ToString(); \
                 enabled = [bool]$t.Settings.Enabled; \
                 last_run_time = if ($info -and $info.LastRunTime.Year -gt 1999) {{ $info.LastRunTime.ToString('o') }} else {{ $null }}; \
                 last_task_result = if ($info) {{ [int64]$info.LastTaskResult }} else {{ $null }} \
               }} -Compress \
             }} catch {{ \
               $msg = $_.Exception.Message; \
               if ($_.CategoryInfo.Category -eq 'ObjectNotFound' -or $msg -match 'No MSFT_ScheduledTask|cannot find the file|0x80070002') {{ \
                 ConvertTo-Json @{{ query_ok = $true; installed = $false }} -Compress \
               }} else {{ \
                 ConvertTo-Json @{{ query_ok = $false; error = $msg }} -Compress \
               }} \
             }}"
        );
        let encoded = encode_powershell_command_utf16le_b64(&script);

        match Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
                    let query_ok = val
                        .get("query_ok")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if query_ok {
                        task_query_ok = true;
                        installed = val
                            .get("installed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if installed {
                            task_state = val
                                .get("state")
                                .and_then(|v| v.as_str())
                                .unwrap_or("Unknown")
                                .to_string();
                            enabled = val
                                .get("enabled")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            last_run_time = val
                                .get("last_run_time")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            last_task_result = val.get("last_task_result").and_then(|v| v.as_i64());
                        } else {
                            task_state = "NotInstalled".to_string();
                        }
                    } else {
                        detail = Some(
                            val.get("error")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| format!("scheduled task query failed: {s}"))
                                .unwrap_or_else(|| "scheduled task query failed".into()),
                        );
                    }
                } else {
                    detail = Some("malformed JSON from Scheduled Task query".into());
                }
            }
            Ok(out) => {
                detail = Some(format!("scheduled task query exited with {}", out.status));
            }
            Err(err) => {
                detail = Some(format!("failed querying scheduled task: {err}"));
            }
        }
    }

    let probe = hcs.probe_vmhost_capabilities();
    let (vm_list_ok, running_warm_vms, active_sessions) = match hcs.list_warm_vms() {
        Ok((managed, _)) => {
            let running = managed
                .iter()
                .filter(|m| m.state.eq_ignore_ascii_case("Running"))
                .count();
            let active = managed.iter().map(|m| m.active_connections).sum();
            (true, running, active)
        }
        Err(err) => {
            if probe.is_some() {
                let msg = format!("failed enumerating warm VMs: {err}");
                detail = match detail {
                    Some(prev) => Some(format!("{prev}; {msg}")),
                    None => Some(msg),
                };
            }
            (false, 0, 0)
        }
    };

    VmHostServiceStatus {
        supported: true,
        task_name: VMHOST_TASK_NAME.to_string(),
        task_query_ok,
        installed,
        task_state,
        enabled,
        last_run_time,
        last_task_result,
        vmhost_reachable: probe.is_some(),
        warm_vm: probe.as_ref().is_some_and(|p| p.warm_vm),
        multi_session: probe.as_ref().is_some_and(|p| p.multi_session),
        vm_list_ok,
        running_warm_vms,
        active_sessions,
        owner_sid: probe.map(|p| p.owner_sid),
        detail,
    }
}

#[cfg(test)]
mod schtasks_and_marker_tests {
    use super::*;

    #[test]
    fn schtasks_list_parser_handles_real_windows_output_and_dates() {
        // Consistent two-trigger block output (same task state/timestamps across triggers).
        let sample = "\r\n\
Folder: \\\r\n\
HostName:                             ALGORITHM\r\n\
TaskName:                             \\BerthVmHost\r\n\
Next Run Time:                        N/A\r\n\
Status:                               Running\r\n\
Logon Mode:                           Interactive/Background\r\n\
Last Run Time:                        30/12/2026 7:57:07 am\r\n\
Last Result:                          267009\r\n\
Author:                               N/A\r\n\
Task To Run:                          C:\\Users\\test\\.local\\bin\\berth-vmhost.exe --serve --pipe \"\\\\.\\pipe\\Berth\\vmhost\"\r\n\
Scheduled Task State:                 Enabled\r\n\
\r\n\
HostName:                             ALGORITHM\r\n\
TaskName:                             \\BerthVmHost\r\n\
Next Run Time:                        N/A\r\n\
Status:                               Running\r\n\
Last Run Time:                        30/12/2026 7:57:07 am\r\n\
Last Result:                          267009\r\n\
Scheduled Task State:                 Enabled\r\n";

        // 30/12/2026 is unambiguous even without `date_order` because 30 > 12.
        let fixed_plus8 = FixedOffset::east_opt(8 * 3600).unwrap();
        let parsed = parse_schtasks_list_output(sample, "BerthVmHost", None, Some(fixed_plus8))
            .expect("consistent multi-trigger DMY schtasks output should parse");
        assert_eq!(parsed.task_state, "Running");
        assert!(parsed.enabled);
        assert_eq!(parsed.last_task_result, Some(267009));
        let ts = parsed.last_run_time.expect("timestamp expected");
        assert_eq!(ts, "2026-12-30T07:57:07+08:00");

        // Conflicting second block (e.g. `Running` vs `Disabled`) MUST fall back to PowerShell!
        let conflicting_blocks = sample.replacen(
            "Status:                               Running\r\nLast Run Time:                        30/12/2026 7:57:07 am\r\nLast Result:                          267009\r\nScheduled Task State:                 Enabled",
            "Status:                               Disabled\r\nLast Run Time:                        30/12/2026 7:57:07 am\r\nLast Result:                          267009\r\nScheduled Task State:                 Disabled",
            1,
        );
        assert!(
            parse_schtasks_list_output(&conflicting_blocks, "BerthVmHost", None, Some(fixed_plus8))
                .is_none(),
            "conflicting multi-trigger blocks must fall back to PowerShell"
        );

        // Conflicting duplicate field within a single block MUST fall back to PowerShell!
        let conflicting_dup_field = sample.replacen(
            "Status:                               Running\r\n",
            "Status:                               Running\r\nStatus:                               Disabled\r\n",
            1,
        );
        assert!(
            parse_schtasks_list_output(
                &conflicting_dup_field,
                "BerthVmHost",
                None,
                Some(fixed_plus8)
            )
            .is_none(),
            "conflicting duplicate Status field in one block must fall back to PowerShell"
        );

        // Ambiguous date `03/04/2026` MUST fail when `date_order` is `None` (triggers locale/PowerShell),
        // and disambiguate cleanly when `date_order` is known.
        let ambiguous = sample.replace("30/12/2026 7:57:07 am", "03/04/2026 7:57:07 pm");
        assert!(
            parse_schtasks_list_output(&ambiguous, "BerthVmHost", None, Some(fixed_plus8))
                .is_none(),
            "ambiguous date without locale order must fall back"
        );
        let dmy = parse_schtasks_list_output(
            &ambiguous,
            "BerthVmHost",
            Some(DateOrder::Dmy),
            Some(fixed_plus8),
        )
        .expect("DMY disambiguation");
        assert_eq!(
            dmy.last_run_time.as_deref(),
            Some("2026-04-03T19:57:07+08:00")
        );
        let mdy = parse_schtasks_list_output(
            &ambiguous,
            "BerthVmHost",
            Some(DateOrder::Mdy),
            Some(fixed_plus8),
        )
        .expect("MDY disambiguation");
        assert_eq!(
            mdy.last_run_time.as_deref(),
            Some("2026-03-04T19:57:07+08:00")
        );

        // `N/A` last run time produces `None` cleanly; blank or malformed pre-2000 MUST fail!
        let na = sample.replace("30/12/2026 7:57:07 am", "N/A");
        let parsed_na =
            parse_schtasks_list_output(&na, "BerthVmHost", None, Some(fixed_plus8)).unwrap();
        assert_eq!(parsed_na.last_run_time, None);

        let blank = sample.replace("30/12/2026 7:57:07 am", "");
        assert!(
            parse_schtasks_list_output(&blank, "BerthVmHost", None, Some(fixed_plus8)).is_none(),
            "blank Last Run Time must trigger PowerShell fallback"
        );
        let bad_pre2000 = sample.replace("30/12/2026 7:57:07 am", "31/02/1999 99:99:99 am");
        assert!(
            parse_schtasks_list_output(
                &bad_pre2000,
                "BerthVmHost",
                Some(DateOrder::Dmy),
                Some(fixed_plus8)
            )
            .is_none(),
            "malformed pre-2000 timestamp must fail validation instead of returning Ok(None)"
        );
        let valid_pre2000 = sample.replace("30/12/2026 7:57:07 am", "30/11/1999 12:00:00 am");
        assert_eq!(
            parse_schtasks_list_output(
                &valid_pre2000,
                "BerthVmHost",
                Some(DateOrder::Dmy),
                Some(fixed_plus8)
            )
            .unwrap()
            .last_run_time,
            None
        );

        // Windows fixed-offset TZ parser: accepts all-zero StandardStart/DaylightStart
        // (e.g. Singapore/China UTC+8) and REJECTS DST-observing timezones (e.g. London)!
        let fixed_tz_reg = "\
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation\r\n\
    Bias    REG_DWORD    0xfffffe20\r\n\
    StandardBias    REG_DWORD    0x0\r\n\
    DaylightStart    REG_BINARY    00000000000000000000000000000000\r\n\
    StandardStart    REG_BINARY    00000000000000000000000000000000\r\n\
    DynamicDaylightTimeDisabled    REG_DWORD    0x0\r\n\
    ActiveTimeBias    REG_DWORD    0xfffffe20\r\n";
        assert_eq!(
            parse_windows_fixed_timezone_offset(fixed_tz_reg),
            Some(fixed_plus8)
        );
        let dst_london_reg = "\
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation\r\n\
    Bias    REG_DWORD    0x0\r\n\
    StandardBias    REG_DWORD    0x0\r\n\
    DaylightStart    REG_BINARY    00000300050001000000000000000000\r\n\
    StandardStart    REG_BINARY    00000a00050002000000000000000000\r\n\
    DynamicDaylightTimeDisabled    REG_DWORD    0x0\r\n\
    ActiveTimeBias    REG_DWORD    0x0\r\n";
        assert_eq!(
            parse_windows_fixed_timezone_offset(dst_london_reg),
            None,
            "DST-observing Windows timezone must fall back to PowerShell on WSL2"
        );
        let contradictory_reg = fixed_tz_reg.replace(
            "ActiveTimeBias    REG_DWORD    0xfffffe20",
            "ActiveTimeBias    REG_DWORD    0x0",
        );
        assert_eq!(
            parse_windows_fixed_timezone_offset(&contradictory_reg),
            None,
            "contradictory ActiveTimeBias vs Bias+StandardBias must fall back to PowerShell"
        );

        // Wrong task name or localized non-English fields MUST return None (PowerShell fallback).
        assert!(parse_schtasks_list_output(sample, "OtherTask", None, Some(fixed_plus8)).is_none());
        let localized = sample.replace(
            "Status:                               Running",
            "状态: 正在运行",
        );
        assert!(
            parse_schtasks_list_output(&localized, "BerthVmHost", None, Some(fixed_plus8))
                .is_none()
        );

        // Windows sShortDate registry pattern parser.
        assert_eq!(
            parse_windows_short_date_order("d/M/yyyy"),
            Some(DateOrder::Dmy)
        );
        assert_eq!(
            parse_windows_short_date_order("M/d/yyyy"),
            Some(DateOrder::Mdy)
        );
        assert_eq!(
            parse_windows_short_date_order("yyyy-MM-dd"),
            Some(DateOrder::Ymd)
        );
    }

    #[test]
    fn hcs_backend_reports_unpreserved_projection_markers_from_accounts_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let accounts_dir = tmp.path().join("accounts");
        let acct_clean = accounts_dir.join("acct-clean");
        let acct_marked = accounts_dir.join("acct-marked");
        let acct_corrupt = accounts_dir.join("acct-corrupt");
        std::fs::create_dir_all(&acct_clean).unwrap();
        std::fs::create_dir_all(&acct_marked).unwrap();
        std::fs::create_dir_all(&acct_corrupt).unwrap();

        let home_marked = acct_marked.join("home.vhdx");
        crate::vm::write_unpreserved_projection_marker_with_runtime(
            &home_marked,
            "vm-acct-marked",
            Some("rt-123"),
            "guest tmpfs drain interrupted",
        )
        .unwrap();
        let home_corrupt = acct_corrupt.join("home.vhdx");
        std::fs::write(
            crate::vm::unpreserved_projection_marker_path(&home_corrupt),
            b"{ not valid json",
        )
        .unwrap();

        let backend = HcsBackend::new(HcsConfig {
            accounts_dir: Some(accounts_dir.clone()),
            mode_override: Some(HcsExecutionMode::Unsupported),
            ..HcsConfig::default()
        });
        assert!(!backend.has_unpreserved_projection_for_vm(Some(&accounts_dir), "vm-acct-clean"));
        assert!(backend.has_unpreserved_projection_for_vm(Some(&accounts_dir), "vm-acct-marked"));
        assert!(backend.has_unpreserved_projection_for_vm(Some(&accounts_dir), "vm-acct-corrupt"));
        assert!(!backend.has_unpreserved_projection_for_vm(Some(&accounts_dir), "vm-../escape"));
    }
}
