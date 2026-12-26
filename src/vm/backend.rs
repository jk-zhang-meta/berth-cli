//! Platform-agnostic Micro-VM backend seam (`VmBackend`) and shared specifications.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::vm::apple_vz::{AppleVzBackend, AppleVzConfig};
use crate::vm::firecracker::{FirecrackerBackend, FirecrackerConfig};
use crate::vm::hcs_backend::{HcsBackend, HcsConfig, HcsExecutionMode};
use crate::vm::transport::GuestTransport;

/// Default host<->guest `berth-guestd` multiplex control vsock port.
pub const DEFAULT_GUESTD_VSOCK_PORT: u32 = 5000;

/// Default idle auto-shutdown timeout (20 minutes, inside the 15–30 min policy window).
pub const DEFAULT_IDLE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// Default graceful shutdown window before escalating to force kill.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Unified, fail-closed error surface across all `crate::vm` subsystems.
#[derive(Debug, Error)]
pub enum VmError {
    #[error("host VM backend '{backend}' is unavailable: {reason}")]
    HostUnsupported {
        backend: &'static str,
        reason: String,
    },

    #[error("invalid VM specification or configuration: {0}")]
    InvalidConfig(String),

    #[error("VM backend '{backend}' error: {message}")]
    Backend {
        backend: &'static str,
        message: String,
    },

    #[error("VM '{vm_id}' not found")]
    VmNotFound { vm_id: String },

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("protocol error: {0}")]
    Protocol(#[from] berth_protocol::ProtocolError),

    #[error("image store error: {0}")]
    ImageStore(String),

    #[error("signature or artifact verification failed: {0}")]
    VerificationFailed(String),

    #[error("workflow asset rejected: {0}")]
    AssetRejected(String),

    #[error("session mirror error: {0}")]
    SessionSync(String),

    #[error("lock conflict: {0}")]
    LockConflict(String),

    #[error("host exec recursion depth {depth} exceeds maximum allowed depth {max}")]
    RecursionLimitExceeded { depth: u32, max: u32 },

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("unknown agent '{0}'")]
    UnknownAgent(String),

    #[error("exec orchestration failed: {0}")]
    Exec(String),

    #[error("network router error: {0}")]
    Network(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Host virtualization capability probe returned by [`VmBackend::probe_host`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostVmCapabilities {
    pub backend_name: &'static str,
    pub available: bool,
    pub platform: String,
    pub arch: String,
    pub kvm_available: bool,
    pub hcs_available: bool,
    pub apple_vz_available: bool,
    pub is_wsl2: bool,
    pub details: Vec<String>,
    pub remediation: Option<String>,
}

/// Guest vCPU and dynamic memory / ballooning policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPolicy {
    pub vcpu_count: u32,
    pub initial_mib: u64,
    pub min_mib: u64,
    pub max_mib: u64,
    pub balloon_enabled: bool,
    pub free_page_reporting: bool,
    pub deflate_on_oom: bool,
    pub reclaim_target_mib: Option<u64>,
}

impl Default for MemoryPolicy {
    fn default() -> Self {
        Self {
            vcpu_count: 2,
            initial_mib: 1024,
            min_mib: 256,
            max_mib: 4096,
            balloon_enabled: true,
            free_page_reporting: true,
            deflate_on_oom: true,
            reclaim_target_mib: None,
        }
    }
}

impl MemoryPolicy {
    pub fn validate(&self) -> Result<(), VmError> {
        if self.vcpu_count == 0 || self.vcpu_count > 256 {
            return Err(VmError::InvalidConfig(format!(
                "vcpu_count {} must be within 1..=256",
                self.vcpu_count
            )));
        }
        if self.min_mib < 128 {
            return Err(VmError::InvalidConfig(format!(
                "min_mib {} must be >= 128 MiB",
                self.min_mib
            )));
        }
        if self.initial_mib < self.min_mib || self.initial_mib > self.max_mib {
            return Err(VmError::InvalidConfig(format!(
                "initial_mib {} must be within min_mib..=max_mib ({}..={})",
                self.initial_mib, self.min_mib, self.max_mib
            )));
        }
        if let Some(reclaim) = self.reclaim_target_mib
            && reclaim >= self.initial_mib
        {
            return Err(VmError::InvalidConfig(format!(
                "reclaim_target_mib ({reclaim}) must be strictly less than initial_mib ({})",
                self.initial_mib
            )));
        }
        Ok(())
    }
}

/// 3-layer base/agents + mutable sparse `home.img` disk layout for a Micro-VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDiskSpec {
    pub kernel_path: PathBuf,
    pub initrd_path: Option<PathBuf>,
    pub base_layer_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_fs_format: Option<String>,
    #[serde(default)]
    pub base_writable: bool,
    pub base_verity_path: Option<PathBuf>,
    pub base_verity_root_hash: Option<String>,
    pub agents_layer_path: PathBuf,
    pub agents_verity_path: Option<PathBuf>,
    pub agents_verity_root_hash: Option<String>,
    pub home_disk_path: PathBuf,
    pub kernel_cmdline: String,
}

impl LayerDiskSpec {
    /// Returns the declared Layer 1 root filesystem format (`"ext4"` or legacy `"erofs"`).
    pub fn effective_base_fs_format(&self) -> &str {
        match self.base_fs_format.as_deref() {
            Some("ext4") => "ext4",
            _ => "erofs",
        }
    }

    pub fn validate(&self) -> Result<(), VmError> {
        if self.kernel_path.as_os_str().is_empty() {
            return Err(VmError::InvalidConfig(
                "kernel_path must not be empty".into(),
            ));
        }
        if self.base_layer_path.as_os_str().is_empty() {
            return Err(VmError::InvalidConfig(
                "base_layer_path must not be empty".into(),
            ));
        }
        if let Some(ref fmt) = self.base_fs_format
            && !matches!(fmt.as_str(), "erofs" | "ext4")
        {
            return Err(VmError::InvalidConfig(format!(
                "base_fs_format must be 'erofs' or 'ext4', got '{fmt}'"
            )));
        }
        if self.base_writable && self.base_verity_path.is_some() {
            return Err(VmError::InvalidConfig(
                "base_writable cannot be enabled when base_verity_path is attached".into(),
            ));
        }
        if self.base_writable && self.effective_base_fs_format() != "ext4" {
            return Err(VmError::InvalidConfig(
                "base_writable requires base_fs_format = 'ext4'".into(),
            ));
        }
        if self.agents_layer_path.as_os_str().is_empty() {
            return Err(VmError::InvalidConfig(
                "agents_layer_path must not be empty".into(),
            ));
        }
        if self.home_disk_path.as_os_str().is_empty() {
            return Err(VmError::InvalidConfig(
                "home_disk_path must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Builds a unified kernel command line shared across all Micro-VM backends
/// (`FirecrackerBackend`, `HcsBackend`, `AppleVzBackend`).
///
/// Emits neutral `sys.base_verity=<hash>` and `sys.agents_verity=<hash>`
/// parameters ONLY when `layers.initrd_path.is_some()`, because only an early
/// initrd dm-verity mapper consumes them. Direct-to-EROFS boot without an
/// initrd omits both parameters so guest `/proc/cmdline` stays completely clean.
///
/// Security note: host pre-boot Ed25519 manifest signature + SHA-256 artifact
/// verification establishes pre-boot authenticity of immutable image layers,
/// while mounting EROFS directly without a dm-verity initrd provides no
/// runtime block-integrity verification inside the guest.
pub fn build_verity_kernel_cmdline(layers: &LayerDiskSpec, default_cmdline: &str) -> String {
    let mut cmdline = layers.kernel_cmdline.trim().to_string();
    if cmdline.is_empty() {
        cmdline = default_cmdline.trim().to_string();
    }
    if layers.initrd_path.is_none() {
        return cmdline;
    }
    if let Some(ref hash) = layers.base_verity_root_hash {
        let hash = hash.trim();
        if !hash.is_empty() && !cmdline.contains("sys.base_verity=") {
            if !cmdline.is_empty() {
                cmdline.push(' ');
            }
            cmdline.push_str("sys.base_verity=");
            cmdline.push_str(hash);
        }
    }
    if let Some(ref hash) = layers.agents_verity_root_hash {
        let hash = hash.trim();
        if !hash.is_empty() && !cmdline.contains("sys.agents_verity=") {
            if !cmdline.is_empty() {
                cmdline.push(' ');
            }
            cmdline.push_str("sys.agents_verity=");
            cmdline.push_str(hash);
        }
    }
    cmdline
}

/// Immutable regional profile bound to a running account Micro-VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionalProfile {
    pub timezone: String,
    pub locale: String,
    pub country_code: String,
}

/// Desired per-account Micro-VM runtime specification passed to [`VmBackend::ensure_vm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountVmSpec {
    pub account_key: String,
    pub vm_id: String,
    pub generation_id: String,
    pub layers: LayerDiskSpec,
    pub memory: MemoryPolicy,
    pub vsock_cid: Option<u32>,
    pub vsock_port: u32,
    pub extra_vsock_ports: Vec<u32>,
    pub runtime_dir: PathBuf,
    pub idle_timeout: Duration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regional_profile: Option<RegionalProfile>,
}

impl AccountVmSpec {
    pub fn validate(&self) -> Result<(), VmError> {
        validate_safe_id(&self.account_key, "account_key")?;
        validate_safe_id(&self.vm_id, "vm_id")?;
        validate_safe_id(&self.generation_id, "generation_id")?;
        self.layers.validate()?;
        self.memory.validate()?;
        if self.vsock_port == 0 {
            return Err(VmError::InvalidConfig("vsock_port must be non-zero".into()));
        }
        if let Some(cid) = self.vsock_cid
            && cid < 3
        {
            return Err(VmError::InvalidConfig(format!(
                "vsock_cid {cid} must be >= 3 (0/1/2 are reserved by hypervisor/host)"
            )));
        }
        if self.runtime_dir.as_os_str().is_empty() {
            return Err(VmError::InvalidConfig(
                "runtime_dir must not be empty".into(),
            ));
        }
        Ok(())
    }

    /// Returns the deterministic deduplicated list of vsock ports for this VM.
    pub fn all_vsock_ports(&self) -> Vec<u32> {
        let mut ports = vec![self.vsock_port];
        for &p in &self.extra_vsock_ports {
            if p != 0 && !ports.contains(&p) {
                ports.push(p);
            }
        }
        ports.sort_unstable();
        ports
    }
}

/// Live handle identifying an active Micro-VM managed by a [`VmBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandle {
    pub vm_id: String,
    pub account_key: String,
    pub backend_name: String,
    pub generation_id: String,
    pub runtime_id: String,
    pub control_endpoint: String,
    pub vsock_cid: Option<u32>,
    pub vsock_port: u32,
    pub pid: Option<u32>,
    pub created_at_unix: i64,
}

/// Compact platform-agnostic Micro-VM hypervisor seam.
///
/// Every concrete hypervisor implementation (`FirecrackerBackend`, `HcsBackend`,
/// `AppleVzBackend`, and `FakeVmBackend`) sits strictly behind this trait so
/// `VmManager`, `ExecOrchestrator`, and tests share one uniform contract.
pub trait VmBackend: Send + Sync {
    /// Static human-readable backend identifier (e.g. `"firecracker"`, `"hcs"`, `"apple-vz"`).
    fn name(&self) -> &'static str;

    /// Probes host hypervisor prerequisites without mutating state.
    fn probe_host(&self) -> HostVmCapabilities;

    /// Ensures a running Micro-VM matching `spec`, reusing an existing live VM
    /// when safe or booting a fresh one.
    fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError>;

    /// Opens a multiplexed `berth-protocol` byte transport to `berth-guestd` inside the VM.
    fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError>;

    /// Applies updated memory / virtio-balloon policy to a running VM.
    fn configure_memory(&self, handle: &VmHandle, policy: &MemoryPolicy) -> Result<(), VmError>;

    /// Requests graceful guest shutdown (optionally running `fstrim` on `home.img`)
    /// within `grace` before escalating.
    fn shutdown_graceful(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
    ) -> Result<(), VmError>;

    /// Immediately terminates the VM and cleans up backend-owned runtime resources.
    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError>;
}

/// Selects the appropriate production [`VmBackend`] for the current host OS.
pub fn select_host_backend() -> Arc<dyn VmBackend> {
    if cfg!(target_os = "macos") {
        return Arc::new(AppleVzBackend::new(AppleVzConfig::default()));
    }
    if cfg!(windows) || detect_wsl2() {
        return Arc::new(HcsBackend::new(HcsConfig::default()));
    }
    Arc::new(FirecrackerBackend::new(FirecrackerConfig::default()))
}

/// Detects whether the current process is executing inside WSL2 Linux.
pub fn detect_wsl2() -> bool {
    let env_distro = std::env::var("WSL_DISTRO_NAME").ok();
    let proc_version = std::fs::read_to_string("/proc/version").ok();
    detect_wsl2_from_signals(
        cfg!(target_os = "linux"),
        env_distro.as_deref(),
        proc_version.as_deref(),
    )
}

/// Pure, testable WSL2 detection helper.
pub fn detect_wsl2_from_signals(
    is_linux: bool,
    wsl_distro_name: Option<&str>,
    proc_version: Option<&str>,
) -> bool {
    if !is_linux {
        return false;
    }
    if wsl_distro_name.is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    if let Some(ver) = proc_version {
        let lower = ver.to_ascii_lowercase();
        return lower.contains("microsoft") || lower.contains("wsl");
    }
    false
}

/// Detects the current HCS execution mode from OS and WSL2 signals.
pub fn detect_hcs_mode() -> HcsExecutionMode {
    if cfg!(windows) {
        HcsExecutionMode::NativeWindowsPipe
    } else if detect_wsl2() {
        HcsExecutionMode::Wsl2Bridge
    } else {
        HcsExecutionMode::Unsupported
    }
}

/// Validates a safe identifier matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
pub fn validate_safe_id(value: &str, field: &str) -> Result<(), VmError> {
    if value.is_empty() || value.len() > 128 {
        return Err(VmError::InvalidConfig(format!(
            "{field} must be 1..=128 characters, got len {}",
            value.len()
        )));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(VmError::InvalidConfig(format!(
            "{field} must begin with an ASCII alphanumeric character: '{value}'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(VmError::InvalidConfig(format!(
            "{field} contains disallowed characters: '{value}'"
        )));
    }
    if value.contains("..") {
        return Err(VmError::InvalidConfig(format!(
            "{field} must not contain '..': '{value}'"
        )));
    }
    Ok(())
}

/// Validates a safe basename with zero path traversal components.
pub fn validate_safe_filename(value: &str, field: &str) -> Result<(), VmError> {
    if value.is_empty() || value.len() > 255 {
        return Err(VmError::InvalidConfig(format!(
            "{field} must be 1..=255 characters, got len {}",
            value.len()
        )));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(VmError::InvalidConfig(format!(
            "{field} must begin with an ASCII alphanumeric character: '{value}'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || value.contains("..")
    {
        return Err(VmError::InvalidConfig(format!(
            "{field} must be a safe basename without path traversal: '{value}'"
        )));
    }
    Ok(())
}

/// Encodes bytes as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into 32 bytes.
pub(crate) fn decode_hex_32(input: &str) -> Result<[u8; 32], VmError> {
    let s = input.trim();
    if s.len() != 64 {
        return Err(VmError::AuthFailed(format!(
            "expected 64 hex characters, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, VmError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VmError::AuthFailed(format!("invalid hex byte 0x{b:02x}"))),
    }
}

/// RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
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

/// Constant-time slice equality.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes lowercase SHA-256 hex digest of an on-disk file via streaming reads.
pub(crate) fn sha256_file_hex(path: &Path) -> Result<(u64, String), VmError> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, encode_hex(&hasher.finalize())))
}

/// Computes lowercase SHA-256 hex digest of an in-memory byte slice.
pub(crate) fn sha256_bytes_hex(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}
