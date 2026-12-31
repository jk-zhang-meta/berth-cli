//! Persistent Unix Warm-VM Host Daemon (`berth vm service run`) and client
//! backend (`UnixVmHostBackend`) for macOS Apple Silicon (`apple-vz`) and
//! Native Linux (`firecracker`).
//!
//! Architecture:
//! - Listens on a private `0600` Unix domain socket (`<state_dir>/vm/vmhost.sock`,
//!   falling back to `/tmp/berth-vmhost-<uid>.sock` if `sun_path` exceeds 85 bytes)
//!   guarded by an exclusive `flock` singleton lock (`vmhost.lock`).
//! - Speaks 4-byte big-endian length-prefixed JSON frames (max 1 MiB) covering
//!   `Ping`, `Probe`, `EnsureVm`, `ConfigureMemory`, `ShutdownVm`, and `ListVms`.
//! - Persists active warm VM specs atomically (`0600`) in `warm-vms.json` so
//!   on macOS LaunchAgent / Linux `systemd --user` boot startup, previously active
//!   account VMs are automatically pre-warmed.
//! - Direct vsock transport (`AppleVzBackend::open_transport_uds` /
//!   `FirecrackerBackend::open_transport_uds`) connects straight to the warm
//!   VM's UDS with zero extra proxy hop; CLI exit detaches cleanly without
//!   shutting down the VM.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(unix)]
use std::sync::RwLock;
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(unix)]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::vm::apple_vz::AppleVzBackend;
use crate::vm::backend::{
    AccountVmSpec, HostVmCapabilities, MemoryPolicy, ShutdownOutcome, VmBackend, VmError, VmHandle,
    WarmVmInfo, encode_hex,
};
use crate::vm::firecracker::FirecrackerBackend;
#[cfg(unix)]
use crate::vm::manager::{
    HomeDiskLock, is_lock_path_held_exclusively_in_process, prepare_disposable_ext4_root_clone,
    read_unpreserved_projection_marker,
};
use crate::vm::manager::{is_lock_path_held_in_process, session_lock_path_for_home_disk};
use crate::vm::transport::GuestTransport;

/// Maximum JSON control frame size (1 MiB) over `vmhost.sock`.
pub const MAX_UNIX_VMHOST_FRAME_BYTES: usize = 1024 * 1024;

/// Protocol feature capabilities advertised in `UnixVmHostResponse::Pong`.
pub const UNIX_VMHOST_FEATURES: &[&str] = &[
    "warm_vm",
    "recycle_idle",
    "prewarm_registry",
    "multi_session",
    "workflow_sync_truncated",
];

/// Schema version for Unix `warm-vms.json`.
pub const UNIX_WARM_REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Default cap on persisted VMs pre-warmed automatically on daemon boot.
pub const DEFAULT_UNIX_MAX_PREWARM_VMS: usize = 4;

/// macOS LaunchAgent label installed under `~/Library/LaunchAgents/`.
pub const MACOS_LAUNCHAGENT_LABEL: &str = "com.berth.vmhost";

/// Native Linux `systemd --user` service unit name.
pub const LINUX_SYSTEMD_UNIT_NAME: &str = "berth-vmhost.service";

/// Maximum safe UDS path bytes leaving headroom for sibling `.tmp` atomic rename.
const SAFE_UDS_PATH_BYTES: usize = 85;

#[cfg(unix)]
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Resolves the private `0600` Unix domain socket path for `berth vm service run`.
pub fn resolve_unix_vmhost_socket_path(state_dir: &Path) -> PathBuf {
    let preferred = state_dir.join("vm").join("vmhost.sock");
    if preferred.to_string_lossy().len() <= SAFE_UDS_PATH_BYTES {
        return preferred;
    }
    #[cfg(unix)]
    {
        let uid = rustix::process::getuid().as_raw();
        let canonical = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
        let digest = encode_hex(&Sha256::digest(canonical.to_string_lossy().as_bytes()));
        let short = &digest[..16];
        PathBuf::from(format!("/tmp/berth-vmhost-{uid}-{short}.sock"))
    }
    #[cfg(not(unix))]
    {
        preferred
    }
}

/// Resolves the singleton lock file path for `berth vm service run`.
pub fn resolve_unix_vmhost_lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join("vm").join("vmhost.lock")
}

/// Resolves the persisted warm-VM registry path (`warm-vms.json`).
pub fn resolve_unix_vmhost_warm_registry_path(state_dir: &Path) -> PathBuf {
    state_dir.join("vm").join("warm-vms.json")
}

/// Resolves the headless daemon log file path (`vmhost.log`).
pub fn resolve_unix_vmhost_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join("vm").join("vmhost.log")
}

/// Computes a canonical SHA-256 digest over an [`AccountVmSpec`] covering
/// generation, layers, memory, vsock ports, and regional profile.
pub fn unix_account_vm_spec_digest(spec: &AccountVmSpec) -> Result<String, VmError> {
    #[derive(Serialize)]
    struct CanonicalSpec<'a> {
        vm_id: &'a str,
        account_key: &'a str,
        generation_id: &'a str,
        kernel_path: String,
        initrd_path: Option<String>,
        base_layer_path: String,
        base_fs_format: &'a str,
        base_verity_root_hash: Option<&'a str>,
        agents_layer_path: String,
        agents_verity_root_hash: Option<&'a str>,
        home_disk_path: String,
        kernel_cmdline: &'a str,
        vcpu_count: u32,
        initial_mib: u64,
        min_mib: u64,
        max_mib: u64,
        balloon_enabled: bool,
        vsock_cid: Option<u32>,
        vsock_ports: Vec<u32>,
        regional_profile: Option<&'a crate::vm::backend::RegionalProfile>,
    }

    let canonical = CanonicalSpec {
        vm_id: &spec.vm_id,
        account_key: &spec.account_key,
        generation_id: &spec.generation_id,
        kernel_path: spec.layers.kernel_path.to_string_lossy().into_owned(),
        initrd_path: spec
            .layers
            .initrd_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        base_layer_path: spec.layers.base_layer_path.to_string_lossy().into_owned(),
        base_fs_format: spec.layers.effective_base_fs_format(),
        base_verity_root_hash: spec.layers.base_verity_root_hash.as_deref(),
        agents_layer_path: spec.layers.agents_layer_path.to_string_lossy().into_owned(),
        agents_verity_root_hash: spec.layers.agents_verity_root_hash.as_deref(),
        home_disk_path: spec.layers.home_disk_path.to_string_lossy().into_owned(),
        kernel_cmdline: spec.layers.kernel_cmdline.trim(),
        vcpu_count: spec.memory.vcpu_count,
        initial_mib: spec.memory.initial_mib,
        min_mib: spec.memory.min_mib,
        max_mib: spec.memory.max_mib,
        balloon_enabled: spec.memory.balloon_enabled,
        vsock_cid: spec.vsock_cid,
        vsock_ports: spec.all_vsock_ports(),
        regional_profile: spec.regional_profile.as_ref(),
    };
    let bytes =
        serde_json::to_vec(&canonical).map_err(|e| VmError::InvalidConfig(e.to_string()))?;
    Ok(encode_hex(&Sha256::digest(&bytes)))
}

/// Control requests accepted by `berth vm service run` over `vmhost.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UnixVmHostRequest {
    Ping {
        #[serde(default)]
        nonce: String,
    },
    Probe,
    EnsureVm {
        spec: Box<AccountVmSpec>,
        #[serde(default)]
        recycle_if_idle: bool,
        #[serde(default)]
        persist_warm: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_owner_token: Option<String>,
    },
    OpenTransport {
        vm_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_id: Option<String>,
    },
    ConfigureMemory {
        handle: VmHandle,
        policy: MemoryPolicy,
    },
    ShutdownVm {
        vm_id: String,
        #[serde(default)]
        fstrim: bool,
        #[serde(default)]
        grace_ms: u64,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        persisted_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_owner_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_id: Option<String>,
    },
    ListVms {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_owner_token: Option<String>,
    },
    /// Atomically quiesces new admissions and confirms zero active/running VMs
    /// before non-forced service uninstall, or resumes (`enable: false`) on rollback.
    Quiesce {
        #[serde(default = "default_quiesce_enable")]
        enable: bool,
    },
}

fn default_quiesce_enable() -> bool {
    true
}

/// Owned wire representation of [`HostVmCapabilities`] for JSON serialization
/// over `vmhost.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixHostCapabilities {
    pub backend_name: String,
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

impl From<HostVmCapabilities> for UnixHostCapabilities {
    fn from(caps: HostVmCapabilities) -> Self {
        Self {
            backend_name: caps.backend_name.to_string(),
            available: caps.available,
            platform: caps.platform,
            arch: caps.arch,
            kvm_available: caps.kvm_available,
            hcs_available: caps.hcs_available,
            apple_vz_available: caps.apple_vz_available,
            is_wsl2: caps.is_wsl2,
            details: caps.details,
            remediation: caps.remediation,
        }
    }
}

impl UnixHostCapabilities {
    pub fn into_host_capabilities(self, backend_name: &'static str) -> HostVmCapabilities {
        HostVmCapabilities {
            backend_name,
            available: self.available,
            platform: self.platform,
            arch: self.arch,
            kvm_available: self.kvm_available,
            hcs_available: self.hcs_available,
            apple_vz_available: self.apple_vz_available,
            is_wsl2: self.is_wsl2,
            details: self.details,
            remediation: self.remediation,
        }
    }
}

/// Control responses returned by `berth vm service run` over `vmhost.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UnixVmHostResponse {
    Pong {
        nonce: String,
        backend_name: String,
        pid: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    Probe {
        capabilities: UnixHostCapabilities,
    },
    VmReady {
        handle: VmHandle,
        #[serde(default)]
        reused_warm: bool,
    },
    StreamReady {
        vm_id: String,
        runtime_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    Ok,
    VmStopped {
        vm_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forced: Option<bool>,
    },
    VmList {
        vms: Vec<WarmVmInfo>,
    },
    Error {
        message: String,
    },
}

/// One persisted warm VM entry stored in `<state_dir>/vm/warm-vms.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixPersistedWarmVmRecord {
    pub vm_id: String,
    pub spec: AccountVmSpec,
    pub updated_at_unix: i64,
}

/// On-disk JSON registry for Unix warm VM pre-warming across reboots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixWarmVmRegistryFile {
    pub schema_version: u32,
    #[serde(default)]
    pub vms: BTreeMap<String, UnixPersistedWarmVmRecord>,
}

impl Default for UnixWarmVmRegistryFile {
    fn default() -> Self {
        Self {
            schema_version: UNIX_WARM_REGISTRY_SCHEMA_VERSION,
            vms: BTreeMap::new(),
        }
    }
}

impl UnixWarmVmRegistryFile {
    pub fn load(path: &Path) -> Result<Self, VmError> {
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        let parsed: Self = serde_json::from_str(&raw).map_err(|e| {
            VmError::InvalidConfig(format!(
                "corrupt Unix warm VM registry '{}': {e}",
                path.display()
            ))
        })?;
        if parsed.schema_version != UNIX_WARM_REGISTRY_SCHEMA_VERSION {
            return Err(VmError::InvalidConfig(format!(
                "unsupported Unix warm VM registry schema_version {} (expected {UNIX_WARM_REGISTRY_SCHEMA_VERSION})",
                parsed.schema_version
            )));
        }
        Ok(parsed)
    }

    pub fn upsert(&mut self, vm_id: impl Into<String>, spec: AccountVmSpec, updated_at_unix: i64) {
        let vm_id = vm_id.into();
        self.vms.insert(
            vm_id.clone(),
            UnixPersistedWarmVmRecord {
                vm_id,
                spec,
                updated_at_unix,
            },
        );
    }

    pub fn remove(&mut self, vm_id: &str) -> bool {
        self.vms.remove(vm_id).is_some()
    }

    pub fn ordered_for_prewarm(&self, max_vms: usize) -> Vec<UnixPersistedWarmVmRecord> {
        if max_vms == 0 {
            return Vec::new();
        }
        let mut records: Vec<UnixPersistedWarmVmRecord> = self.vms.values().cloned().collect();
        records.sort_by(|a, b| {
            b.updated_at_unix
                .cmp(&a.updated_at_unix)
                .then_with(|| a.vm_id.cmp(&b.vm_id))
        });
        records.truncate(max_vms);
        records
    }

    /// Atomically persists `warm-vms.json` with mode `0600` (temp file + `sync_all` + `rename`).
    pub fn save_atomic(&self, path: &Path) -> Result<(), VmError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| VmError::InvalidConfig(format!("serialize warm-vms.json: {e}")))?;
        bytes.push(b'\n');

        let tmp_path = path.with_file_name(format!(
            ".warm-vms.{}.{}.tmp",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let write_res = (|| -> io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }
}

/// Writes a 4-byte BE length-prefixed JSON control frame.
pub fn write_unix_vmhost_frame<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), VmError> {
    let payload = serde_json::to_vec(msg).map_err(|e| VmError::Backend {
        backend: "unix-vmhost",
        message: format!("serialize unix-vmhost frame: {e}"),
    })?;
    if payload.is_empty() || payload.len() > MAX_UNIX_VMHOST_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: "unix-vmhost",
            message: format!(
                "unix-vmhost frame size {} outside 1..={MAX_UNIX_VMHOST_FRAME_BYTES}",
                payload.len()
            ),
        });
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a 4-byte BE length-prefixed JSON control frame. Returns `Ok(None)` on clean EOF.
pub fn read_unix_vmhost_frame<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<Option<T>, VmError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_UNIX_VMHOST_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: "unix-vmhost",
            message: format!(
                "invalid unix-vmhost frame length {len} (max {MAX_UNIX_VMHOST_FRAME_BYTES})"
            ),
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload).map_err(|e| VmError::Backend {
        backend: "unix-vmhost",
        message: format!("decode unix-vmhost JSON frame: {e}"),
    })?;
    Ok(Some(decoded))
}

/// Reads a 4-byte BE length-prefixed JSON control frame from a Unix stream
/// while polling `stop_flag` cleanly between frames AND preserving partial
/// bytes across short read timeouts so framing state is never corrupted.
#[cfg(unix)]
fn read_unix_vmhost_frame_cancellable<T: for<'de> Deserialize<'de>>(
    reader: &mut impl Read,
    stop_flag: &AtomicBool,
    mid_frame_timeout: Duration,
) -> Result<Option<T>, VmError> {
    let mut len_buf = [0u8; 4];
    // Wait for the very first byte of the frame while checking `stop_flag` on idle timeouts.
    loop {
        if stop_flag.load(Ordering::Acquire) {
            return Ok(None);
        }
        match reader.read(&mut len_buf[..1]) {
            Ok(0) => return Ok(None),
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }

    let deadline = Instant::now() + mid_frame_timeout;
    let read_rest = |reader: &mut dyn Read, buf: &mut [u8]| -> Result<(), VmError> {
        let mut pos = 0usize;
        while pos < buf.len() {
            if stop_flag.load(Ordering::Acquire) {
                return Err(VmError::Backend {
                    backend: "unix-vmhost",
                    message: "unix vmhost daemon shutting down mid-frame".into(),
                });
            }
            if Instant::now() >= deadline {
                return Err(VmError::Timeout(
                    "timed out waiting for remainder of unix-vmhost frame".into(),
                ));
            }
            match reader.read(&mut buf[pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF mid unix-vmhost frame",
                    )
                    .into());
                }
                Ok(n) => pos += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    };

    read_rest(reader, &mut len_buf[1..])?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_UNIX_VMHOST_FRAME_BYTES {
        return Err(VmError::Backend {
            backend: "unix-vmhost",
            message: format!(
                "invalid unix-vmhost frame length {len} (max {MAX_UNIX_VMHOST_FRAME_BYTES})"
            ),
        });
    }
    let mut payload = vec![0u8; len];
    read_rest(reader, &mut payload)?;
    let decoded = serde_json::from_slice(&payload).map_err(|e| VmError::Backend {
        backend: "unix-vmhost",
        message: format!("decode unix-vmhost JSON frame: {e}"),
    })?;
    Ok(Some(decoded))
}

/// Checks non-blockingly whether any process (or this process) currently holds
/// the OS advisory `flock` on `lock_path` without creating the file if absent.
/// Fails closed (returns `true`) if the lock file exists but cannot be opened.
fn is_lock_file_held(lock_path: &Path) -> bool {
    if is_lock_path_held_in_process(lock_path) {
        return true;
    }
    if !lock_path.exists() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        // Fail closed: an existing lock file we cannot inspect may be held.
        return true;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(_) => true,
    }
}

/// Checks non-blockingly whether another process (or in-process guard) currently
/// holds the VM-lifetime `flock` on `<home_disk>.lock` without creating the file.
pub fn is_home_disk_lock_held(home_disk_path: &Path) -> bool {
    let mut name = home_disk_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "home.img".into());
    name.push(".lock");
    let lock_path = home_disk_path.with_file_name(name);
    is_lock_file_held(&lock_path)
}

/// Checks non-blockingly whether any process (or this process) currently holds
/// an EXCLUSIVE OS advisory `flock` (`LOCK_EX`) on `lock_path`.
#[cfg(unix)]
fn is_exclusive_lock_file_held(lock_path: &Path) -> bool {
    if is_lock_path_held_exclusively_in_process(lock_path) {
        return true;
    }
    if !lock_path.exists() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return true;
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(_) => true,
    }
}

/// Checks non-blockingly whether ANY CLI session OTHER than `caller_token`
/// currently holds an EXCLUSIVE (`LOCK_EX`) lock on `<home_disk>.session.lock`.
#[cfg(unix)]
fn is_exclusive_session_lock_held_by_other(
    home_disk_path: &Path,
    caller_token: Option<&str>,
) -> bool {
    let lock_path = session_lock_path_for_home_disk(home_disk_path);
    if !is_exclusive_lock_file_held(&lock_path) {
        return false;
    }
    if let Some(expected) = caller_token
        && !expected.is_empty()
        && let Ok(raw) = fs::read_to_string(&lock_path)
        && raw.trim() == expected
    {
        return false;
    }
    true
}

/// Checks non-blockingly whether ANY CLI session OTHER than `caller_token`
/// currently holds `<home_disk>.session.lock`.
pub fn is_session_lock_held_by_other(home_disk_path: &Path, caller_token: Option<&str>) -> bool {
    let lock_path = session_lock_path_for_home_disk(home_disk_path);
    if !is_lock_file_held(&lock_path) {
        return false;
    }
    if let Some(expected) = caller_token
        && !expected.is_empty()
        && let Ok(raw) = fs::read_to_string(&lock_path)
        && raw.trim() == expected
    {
        return false;
    }
    true
}

/// Configuration for running the Unix persistent warm-VM host daemon.
#[derive(Debug, Clone)]
pub struct UnixVmHostDaemonConfig {
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub warm_registry_path: PathBuf,
    pub no_prewarm: bool,
    pub max_prewarm: usize,
}

impl UnixVmHostDaemonConfig {
    pub fn from_state_dir(state_dir: &Path, no_prewarm: bool, max_prewarm: usize) -> Self {
        Self {
            socket_path: resolve_unix_vmhost_socket_path(state_dir),
            lock_path: resolve_unix_vmhost_lock_path(state_dir),
            warm_registry_path: resolve_unix_vmhost_warm_registry_path(state_dir),
            no_prewarm,
            max_prewarm,
        }
    }
}

#[cfg(unix)]
struct ManagedUnixDaemonVm {
    spec: AccountVmSpec,
    handle: VmHandle,
    spec_digest: String,
    last_used_unix: i64,
    prewarmed: bool,
    active_transports: usize,
    disposable_root_path: Option<PathBuf>,
    /// VM-lifetime single-writer `<home_disk>.lock` held for as long as the
    /// daemon owns this running VM so direct-backend fallbacks (`BERTH_VM_NO_WARM=1`
    /// or probe hiccups) ALWAYS fail closed with `LockConflict`.
    _home_disk_lock: HomeDiskLock,
}

#[cfg(unix)]
struct UnixActiveTransportGuard {
    state: Arc<UnixDaemonState>,
    vm_id: String,
    runtime_id: String,
}

#[cfg(unix)]
impl Drop for UnixActiveTransportGuard {
    fn drop(&mut self) {
        let mut map = self.state.vms.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&self.vm_id)
            && entry.handle.runtime_id == self.runtime_id
        {
            entry.active_transports = entry.active_transports.saturating_sub(1);
            entry.last_used_unix = now_unix_secs();
        }
    }
}

#[cfg(unix)]
struct UnixPrewarmInFlightGuard {
    set: Arc<Mutex<BTreeSet<String>>>,
    vm_id: String,
}

#[cfg(unix)]
impl UnixPrewarmInFlightGuard {
    fn enter(set: &Arc<Mutex<BTreeSet<String>>>, vm_id: &str) -> Self {
        set.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(vm_id.to_string());
        Self {
            set: Arc::clone(set),
            vm_id: vm_id.to_string(),
        }
    }
}

#[cfg(unix)]
impl Drop for UnixPrewarmInFlightGuard {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.vm_id);
    }
}

#[cfg(unix)]
struct UnixDaemonState {
    backend: Arc<dyn VmBackend>,
    rt: Arc<tokio::runtime::Runtime>,
    hubs: Mutex<HashMap<String, (String, Arc<berth_protocol::VmMuxHub>)>>,
    vms: Mutex<HashMap<String, ManagedUnixDaemonVm>>,
    vm_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    warm_registry_path: PathBuf,
    warm_registry: Mutex<UnixWarmVmRegistryFile>,
    /// Set when loading an existing `warm-vms.json` failed on startup. While
    /// set, registry writes are disabled so persisted records and generation
    /// refs are never overwritten with empty state.
    registry_load_error: Option<String>,
    prewarming_vms: Arc<Mutex<BTreeSet<String>>>,
    admissions_gate: RwLock<()>,
    admissions_quiesced: AtomicBool,
    stop_flag: Arc<AtomicBool>,
}

#[cfg(unix)]
impl UnixDaemonState {
    fn vm_lock(&self, vm_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.vm_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(vm_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn hub_active_clients_with_transports(&self, vm_id: &str, active_transports: usize) -> usize {
        let hub_clients = {
            let map = self.hubs.lock().unwrap_or_else(|e| e.into_inner());
            match map.get(vm_id) {
                Some((_, hub)) if !hub.is_drained_and_idle() => hub.active_clients(),
                _ => 0,
            }
        };
        hub_clients.max(active_transports)
    }

    fn hub_active_clients(&self, vm_id: &str) -> usize {
        let active_transports = self
            .vms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(vm_id)
            .map_or(0, |e| e.active_transports);
        self.hub_active_clients_with_transports(vm_id, active_transports)
    }

    fn wait_briefly_for_idle_hub(&self, vm_id: &str, budget: Duration) -> usize {
        let deadline = Instant::now() + budget;
        loop {
            let active = self.hub_active_clients(vm_id);
            if active == 0 || Instant::now() >= deadline {
                return active;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn close_hub(&self, vm_id: &str) {
        let removed = self
            .hubs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(vm_id);
        if let Some((_, hub)) = removed {
            self.rt.block_on(hub.close());
        }
    }

    /// Waits boundedly for a shutting-down hub to finish draining buffered
    /// terminal envelopes (e.g. `__shutdown_ready__`) before closing it.
    fn close_hub_after_bounded_drain(&self, vm_id: &str, max_wait: Duration) {
        let maybe_hub = self
            .hubs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(vm_id)
            .map(|(_, h)| Arc::clone(h));
        if let Some(hub) = maybe_hub
            && hub.is_shutting_down()
            && !hub.is_drained_and_idle()
        {
            let deadline = Instant::now() + max_wait;
            while !hub.is_drained_and_idle() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        self.close_hub(vm_id);
    }

    /// Reaps a dead VM's hub during non-blocking `list_vms()` reconciliation:
    /// closes immediately on genuine out-of-band crashes, while allowing a
    /// bounded async terminal drain when graceful shutdown is in progress so
    /// buffered `__shutdown_ready__` confirmation reaches the shutdown owner.
    fn reap_dead_vm_hub(self: &Arc<Self>, vm_id: &str) {
        // Round 16 P2-1: Atomically detach the old hub from `self.hubs` so a
        // replacement VM booting immediately for the same `vm_id` gets a clean
        // slot and NEVER calls `close_hub()` on the draining original hub!
        let removed = self
            .hubs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(vm_id);
        let Some((_, hub)) = removed else {
            return;
        };
        if hub.is_shutting_down() && !hub.is_drained_and_idle() {
            self.rt.spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while !hub.is_drained_and_idle() && tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                hub.close().await;
            });
        } else {
            self.rt.block_on(hub.close());
        }
    }

    fn prepare_hub_for_client(
        self: &Arc<Self>,
        vm_id: &str,
        expected_runtime_id: Option<&str>,
    ) -> Result<
        (
            String,
            Arc<berth_protocol::VmMuxHub>,
            berth_protocol::HubAdmissionGuard,
            UnixActiveTransportGuard,
        ),
        String,
    > {
        let (handle, active_transports) = {
            let map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = map.get(vm_id) else {
                return Err(format!("VM '{vm_id}' is not managed by this daemon"));
            };
            if !self.is_entry_alive(entry) {
                return Err(format!("VM '{vm_id}' is not running"));
            }
            if let Some(expected) = expected_runtime_id
                && !expected.is_empty()
                && entry.handle.runtime_id != expected
            {
                return Err(format!(
                    "VM '{vm_id}' runtime_id mismatch (expected '{expected}', live '{}'); refusing to attach to replaced VM",
                    entry.handle.runtime_id
                ));
            }
            (entry.handle.clone(), entry.active_transports)
        };

        if active_transports >= berth_protocol::MAX_HUB_CLIENTS {
            return Err(format!(
                "VM '{vm_id}' is busy ({active_transports} active session(s) connected; max {})",
                berth_protocol::MAX_HUB_CLIENTS
            ));
        }

        enum HubAction {
            Reuse(Arc<berth_protocol::VmMuxHub>),
            Busy(String),
            OpenFresh,
        }

        let action = {
            let map = self.hubs.lock().unwrap_or_else(|e| e.into_inner());
            match map.get(vm_id) {
                Some((rid, hub)) if rid == &handle.runtime_id => {
                    if hub.is_drained_and_idle() {
                        HubAction::OpenFresh
                    } else if hub.is_shutting_down() || hub.is_upstream_closed() {
                        HubAction::Busy(format!(
                            "VM '{vm_id}' is busy (graceful shutdown or terminal frame drain in progress)"
                        ))
                    } else if hub.active_clients() >= berth_protocol::MAX_HUB_CLIENTS {
                        HubAction::Busy(format!(
                            "VM '{vm_id}' is busy ({} active session(s) connected; max {})",
                            hub.active_clients(),
                            berth_protocol::MAX_HUB_CLIENTS
                        ))
                    } else {
                        HubAction::Reuse(Arc::clone(hub))
                    }
                }
                _ => HubAction::OpenFresh,
            }
        };

        let hub = match action {
            HubAction::Reuse(h) => h,
            HubAction::Busy(msg) => return Err(msg),
            HubAction::OpenFresh => {
                self.close_hub(vm_id);
                let tr = {
                    let _enter = self.rt.enter();
                    self.backend
                        .open_transport(&handle)
                        .map_err(|e| e.to_string())?
                };
                let new_hub = berth_protocol::VmMuxHub::from_arc(Arc::clone(tr.mux()));
                self.hubs.lock().unwrap_or_else(|e| e.into_inner()).insert(
                    vm_id.to_string(),
                    (handle.runtime_id.clone(), Arc::clone(&new_hub)),
                );
                new_hub
            }
        };

        // Reserve hub admission atomically UNDER `vm_lock` BEFORE returning
        // and sending `StreamReady` (Round 12 P2-1), blocking concurrent
        // graceful `Shutdown` in the `StreamReady` -> `serve_reserved_client` window!
        let reservation = hub
            .reserve_client()
            .map_err(|err| format!("VM '{vm_id}' is busy (hub admission rejected: {err})"))?;

        {
            let mut map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = map.get_mut(vm_id) else {
                return Err(format!("VM '{vm_id}' disappeared before transport attach"));
            };
            if entry.handle.runtime_id != handle.runtime_id {
                return Err(format!(
                    "VM '{vm_id}' runtime changed concurrently before transport attach"
                ));
            }
            if entry.active_transports >= berth_protocol::MAX_HUB_CLIENTS {
                return Err(format!(
                    "VM '{vm_id}' is busy ({} active session(s) connected; max {})",
                    entry.active_transports,
                    berth_protocol::MAX_HUB_CLIENTS
                ));
            }
            entry.active_transports += 1;
            entry.last_used_unix = now_unix_secs();
            entry.prewarmed = false;
        }

        let guard = UnixActiveTransportGuard {
            state: Arc::clone(self),
            vm_id: vm_id.to_string(),
            runtime_id: handle.runtime_id.clone(),
        };
        Ok((handle.runtime_id, hub, reservation, guard))
    }

    fn is_entry_alive(&self, entry: &ManagedUnixDaemonVm) -> bool {
        // Consult authoritative child status from the inner backend FIRST so
        // exited zombie hypervisors are immediately reaped and never treated
        // as alive by `kill(pid, 0)`.
        if let Some(alive) = self.backend.is_vm_alive(&entry.handle) {
            return alive;
        }
        if entry.handle.control_endpoint.starts_with("memory://") {
            return true;
        }
        // Fallback: check PID liveness before control socket path so a missing
        // UDS never drops `<home>.lock` while the hypervisor process is live.
        if let Some(pid) = entry.handle.pid
            && pid > 0
        {
            return match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None) {
                Ok(()) => true,
                Err(nix::errno::Errno::EPERM) => true,
                Err(nix::errno::Errno::ESRCH) => false,
                Err(_) => true,
            };
        }
        Path::new(&entry.handle.control_endpoint).exists()
    }

    fn handle_ensure_vm(
        &self,
        spec: &AccountVmSpec,
        recycle_if_idle: bool,
        persist_warm: bool,
        is_prewarm: bool,
        session_owner_token: Option<&str>,
    ) -> UnixVmHostResponse {
        if self.stop_flag.load(Ordering::Acquire) {
            return UnixVmHostResponse::Error {
                message: "unix vmhost daemon is shutting down".to_string(),
            };
        }
        if let Err(err) = spec.validate() {
            return UnixVmHostResponse::Error {
                message: err.to_string(),
            };
        }
        let desired_digest = match unix_account_vm_spec_digest(spec) {
            Ok(d) => d,
            Err(err) => {
                return UnixVmHostResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        let probe_existing = {
            let mut map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(&spec.vm_id) {
                let alive = self.is_entry_alive(entry);
                let digest_match = entry.spec_digest == desired_digest;
                if alive
                    && is_exclusive_session_lock_held_by_other(
                        &entry.spec.layers.home_disk_path,
                        session_owner_token,
                    )
                {
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "VM '{}' is busy (another active session holds the exclusive session lock)",
                            spec.vm_id
                        ),
                    };
                }
                if alive && digest_match {
                    let handle = entry.handle.clone();
                    if let Some(e) = map.get_mut(&spec.vm_id) {
                        e.last_used_unix = now_unix_secs();
                        if !is_prewarm {
                            e.prewarmed = false;
                        }
                    }
                    drop(map);
                    if persist_warm && let Err(err) = self.upsert_warm_registry(&spec.vm_id, spec) {
                        return UnixVmHostResponse::Error {
                            message: format!(
                                "failed persisting warm VM registry for '{}': {err}",
                                spec.vm_id
                            ),
                        };
                    }
                    return UnixVmHostResponse::VmReady {
                        handle,
                        reused_warm: true,
                    };
                }
                Some((alive, entry.spec.layers.home_disk_path.clone()))
            } else {
                None
            }
        };

        let existing = if let Some((alive, home_disk_path)) = probe_existing {
            if alive {
                let active_hub =
                    self.wait_briefly_for_idle_hub(&spec.vm_id, Duration::from_millis(500));
                let busy_by_other =
                    is_session_lock_held_by_other(&home_disk_path, session_owner_token);
                if active_hub > 0 || busy_by_other {
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "VM '{}' is busy ({} active session(s) connected); close active sessions before switching generation/region",
                            spec.vm_id,
                            active_hub.max(usize::from(busy_by_other))
                        ),
                    };
                }
                if let Some(marker_reason) = read_unpreserved_projection_marker(&home_disk_path) {
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "refusing to recycle warm VM '{}' due to unresolved projection marker: {marker_reason}",
                            spec.vm_id
                        ),
                    };
                }
                // Round 10 P1-2: Never silently force-recycle a live Running VM
                // inside `EnsureVm` (even if a caller passes `recycle_if_idle: true`),
                // because a crashed sibling may still have guest-side phantom recovery
                // running inside `berth-guestd`'s reaper barrier after `active_hub`
                // drops to 0. Require manager-mediated graceful shutdown first!
                let _ = recycle_if_idle;
                return UnixVmHostResponse::Error {
                    message: format!(
                        "VM '{}' is already Running with mismatched spec digest; daemon-side force recycling is disabled on multi-session hosts — perform manager-mediated graceful shutdown first",
                        spec.vm_id
                    ),
                };
            }
            self.vms
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&spec.vm_id)
        } else {
            None
        };

        if let Some(old) = existing {
            self.close_hub_after_bounded_drain(&spec.vm_id, Duration::from_secs(2));
            let stop_res = self
                .backend
                .shutdown_graceful(&old.handle, false, Duration::from_secs(5))
                .or_else(|_| self.backend.force_kill(&old.handle));
            if let Err(err) = stop_res {
                // Retain ownership in `self.vms` (keeping `<home>.lock` held!)
                // whenever termination could not be confirmed.
                self.vms
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(spec.vm_id.clone(), old);
                return UnixVmHostResponse::Error {
                    message: format!(
                        "failed confirming termination of prior VM '{}' before recreate: {err}",
                        spec.vm_id
                    ),
                };
            }
            remove_unix_child_pid_file(&old.spec.runtime_dir);
            if let Some(ref root_clone) = old.disposable_root_path {
                let _ = fs::remove_file(root_clone);
            }
            drop(old);
        }

        // Acquire the VM-lifetime single-writer `<home_disk>.lock` (and
        // `.session.lock` first when pre-warming so direct launches cannot race
        // generation pins!) BEFORE validating pins, cloning rootfs, or booting.
        let _prewarm_session_lock = if is_prewarm {
            match HomeDiskLock::acquire_session(&spec.layers.home_disk_path) {
                Ok(lock) => Some(lock),
                Err(err) => {
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "VM '{}' is busy (failed acquiring session lock for pre-warm: {err})",
                            spec.vm_id
                        ),
                    };
                }
            }
        } else {
            None
        };
        let home_disk_lock = match HomeDiskLock::acquire(&spec.layers.home_disk_path) {
            Ok(lock) => lock,
            Err(err) => {
                return UnixVmHostResponse::Error {
                    message: format!(
                        "VM '{}' is busy (failed acquiring home disk lock: {err})",
                        spec.vm_id
                    ),
                };
            }
        };

        // For startup pre-warm, validate/acquire the ImageStore generation pin
        // UNDER the held `.session.lock` + `<home>.lock` so a concurrent direct
        // launch can NEVER race pin acquisition or rollback!
        let mut created_prewarm_pin_store: Option<crate::vm::ImageStore> = None;
        if is_prewarm
            && let Some(gen_dir) = spec.layers.kernel_path.parent()
            && let Some(gens_dir) = gen_dir.parent()
            && gens_dir.file_name().is_some_and(|n| n == "generations")
            && let Some(store_root) = gens_dir.parent()
        {
            let store = crate::vm::ImageStore::open(store_root);
            let already_pinned = store
                .list_refs()
                .ok()
                .is_some_and(|m| m.contains_key(&spec.vm_id));
            if let Err(err) = store.acquire_ref(&spec.vm_id, Some(&spec.generation_id)) {
                return UnixVmHostResponse::Error {
                    message: format!(
                        "skipping startup pre-warm for '{}': ImageStore ref pin validation failed ({err})",
                        spec.vm_id
                    ),
                };
            }
            if !already_pinned {
                created_prewarm_pin_store = Some(store);
            }
        }

        // Refuse to clone rootfs or boot if a surviving orphaned hypervisor is
        // still listening on sockets in `spec.runtime_dir`!
        if has_live_hypervisor_socket_in(&spec.runtime_dir) {
            if let Some(store) = created_prewarm_pin_store {
                let _ = store.release_ref(&spec.vm_id);
            }
            return UnixVmHostResponse::Error {
                message: format!(
                    "VM '{}' is busy (surviving hypervisor socket is still active under '{}'); stop it cleanly before booting",
                    spec.vm_id,
                    spec.runtime_dir.display()
                ),
            };
        }

        let mut launch_spec = spec.clone();
        let mut disposable_root_path = None;
        if launch_spec.layers.effective_base_fs_format() == "ext4"
            && launch_spec.layers.initrd_path.is_none()
            && launch_spec.layers.base_layer_path.is_file()
        {
            match prepare_disposable_ext4_root_clone(
                &launch_spec.layers.base_layer_path,
                &launch_spec.layers.home_disk_path,
            ) {
                Ok(clone_path) => {
                    launch_spec.layers.base_layer_path = clone_path.clone();
                    launch_spec.layers.base_writable = true;
                    launch_spec.layers.base_verity_path = None;
                    launch_spec.layers.agents_verity_path = None;
                    disposable_root_path = Some(clone_path);
                }
                Err(err) => {
                    if let Some(store) = created_prewarm_pin_store {
                        let _ = store.release_ref(&spec.vm_id);
                    }
                    return UnixVmHostResponse::Error {
                        message: err.to_string(),
                    };
                }
            }
        }

        match self.backend.ensure_vm(&launch_spec) {
            Ok(handle) => {
                if let Some(pid) = handle.pid
                    && pid > 0
                {
                    record_unix_child_pid_file(&spec.runtime_dir, pid, self.backend.name());
                }
                let mut map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
                map.insert(
                    spec.vm_id.clone(),
                    ManagedUnixDaemonVm {
                        spec: spec.clone(),
                        handle: handle.clone(),
                        spec_digest: desired_digest,
                        last_used_unix: now_unix_secs(),
                        prewarmed: is_prewarm,
                        active_transports: 0,
                        disposable_root_path,
                        _home_disk_lock: home_disk_lock,
                    },
                );
                drop(map);
                if persist_warm && let Err(err) = self.upsert_warm_registry(&spec.vm_id, spec) {
                    // This VM was freshly created in this call (zero user sessions);
                    // roll back cleanly so a failed registry write never leaks it.
                    let removed = self
                        .vms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&spec.vm_id);
                    if let Some(entry) = removed {
                        if self.backend.force_kill(&entry.handle).is_ok() {
                            remove_unix_child_pid_file(&entry.spec.runtime_dir);
                            if let Some(ref root_clone) = entry.disposable_root_path {
                                let _ = fs::remove_file(root_clone);
                            }
                            if let Some(store) = created_prewarm_pin_store {
                                let _ = store.release_ref(&spec.vm_id);
                            }
                            drop(entry);
                        } else {
                            // Keep entry + `<home>.lock` + pin intact if force_kill failed!
                            self.vms
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(spec.vm_id.clone(), entry);
                        }
                    }
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "VM '{}' started, but failed persisting warm VM registry: {err}",
                            spec.vm_id
                        ),
                    };
                }
                UnixVmHostResponse::VmReady {
                    handle,
                    reused_warm: false,
                }
            }
            Err(err) => {
                if let Some(ref root_clone) = disposable_root_path {
                    let _ = fs::remove_file(root_clone);
                }
                if let Some(store) = created_prewarm_pin_store {
                    let _ = store.release_ref(&spec.vm_id);
                }
                UnixVmHostResponse::Error {
                    message: err.to_string(),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_shutdown_vm(
        &self,
        vm_id: &str,
        fstrim: bool,
        grace: Duration,
        force: bool,
        persisted_only: bool,
        session_owner_token: Option<&str>,
        expected_runtime_id: Option<&str>,
    ) -> UnixVmHostResponse {
        let entry = {
            let map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
            map.get(vm_id)
                .map(|e| (e.handle.clone(), e.spec.layers.home_disk_path.clone()))
        };
        if persisted_only && entry.is_some() {
            return UnixVmHostResponse::Error {
                message: format!(
                    "VM '{vm_id}' is busy (already Running after pre-warm); refusing persisted-only cancellation without guest shutdown handshake"
                ),
            };
        }
        let Some((handle, home_disk_path)) = entry else {
            // If a persisted record's runtime_dir still has a live surviving
            // hypervisor socket from a prior daemon exit, refuse to drop its
            // registry record or let the caller unpin its generation!
            let persisted_runtime = self
                .warm_registry
                .lock()
                .ok()
                .and_then(|reg| reg.vms.get(vm_id).map(|r| r.spec.runtime_dir.clone()));
            if let Some(rt_dir) = persisted_runtime
                && has_live_hypervisor_socket_in(&rt_dir)
            {
                return UnixVmHostResponse::Error {
                    message: format!(
                        "VM '{vm_id}' has a surviving hypervisor process serving sockets under '{}'; terminate it explicitly before removing registry/pins",
                        rt_dir.display()
                    ),
                };
            }
            // Metadata-only persisted cleanup (no live graceful hypervisor exit
            // observed — e.g. VM already absent or reaped after a crash): emit
            // `forced: None` so callers NEVER classify this as GracefulConfirmed!
            return match self.remove_warm_registry(vm_id) {
                Ok(true) => UnixVmHostResponse::VmStopped {
                    vm_id: vm_id.to_string(),
                    forced: None,
                },
                Ok(false) => UnixVmHostResponse::Error {
                    message: format!("VM '{vm_id}' is not managed by this daemon"),
                },
                Err(err) => UnixVmHostResponse::Error {
                    message: err.to_string(),
                },
            };
        };

        if let Some(expected) = expected_runtime_id
            && !expected.is_empty()
            && handle.runtime_id != expected
        {
            return UnixVmHostResponse::Error {
                message: format!(
                    "VM '{vm_id}' runtime_id mismatch (expected '{expected}', live '{}'); refusing to terminate replacement VM",
                    handle.runtime_id
                ),
            };
        }

        if !force {
            let active_hub = self.wait_briefly_for_idle_hub(vm_id, Duration::from_millis(500));
            let busy_lock = is_session_lock_held_by_other(&home_disk_path, session_owner_token);
            if active_hub > 0 || busy_lock {
                return UnixVmHostResponse::Error {
                    message: format!(
                        "VM '{vm_id}' is busy ({} active session(s) connected); close active sessions or pass force=true",
                        active_hub.max(usize::from(busy_lock))
                    ),
                };
            }
        }

        self.close_hub(vm_id);

        let res: Result<bool, VmError> = if force {
            self.backend.force_kill(&handle).map(|()| true)
        } else {
            match self
                .backend
                .shutdown_graceful_outcome_for_owner(&handle, fstrim, grace, None)
            {
                Ok(ShutdownOutcome::Graceful) => Ok(false),
                Ok(ShutdownOutcome::Forced) => Ok(true),
                Err(_) => self.backend.force_kill(&handle).map(|()| true),
            }
        };

        match res {
            Ok(was_forced) => {
                let removed = self
                    .vms
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(vm_id);
                if let Some(entry) = removed {
                    remove_unix_child_pid_file(&entry.spec.runtime_dir);
                    if let Some(ref root_clone) = entry.disposable_root_path {
                        let _ = fs::remove_file(root_clone);
                    }
                    drop(entry);
                }
                if let Err(err) = self.remove_warm_registry(vm_id) {
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "VM '{vm_id}' stopped, but failed updating warm registry: {err}"
                        ),
                    };
                }
                UnixVmHostResponse::VmStopped {
                    vm_id: vm_id.to_string(),
                    forced: Some(was_forced),
                }
            }
            Err(err) => UnixVmHostResponse::Error {
                message: err.to_string(),
            },
        }
    }

    fn list_vms(
        self: &Arc<Self>,
        session_owner_token: Option<&str>,
    ) -> Result<Vec<WarmVmInfo>, String> {
        if let Some(ref load_err) = self.registry_load_error {
            return Err(format!(
                "warm VM registry '{}' failed to load on startup ({load_err}); cannot confirm VM list or absence until repaired or removed",
                self.warm_registry_path.display()
            ));
        }
        // Snapshot candidate VM IDs and try-lock each per-VM lifecycle lock
        // BEFORE probing liveness or reaping dead entries, so concurrent
        // `ShutdownVm` / `EnsureVm` calls NEVER have their `<home>.lock` dropped
        // out from under an exiting hypervisor!
        let snapshot_ids: Vec<String> = {
            let map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
            map.keys().cloned().collect()
        };
        let mut out = Vec::new();
        for vm_id in snapshot_ids {
            let lock = self.vm_lock(&vm_id);
            match lock.try_lock() {
                Ok(_vm_guard) => {
                    let mut map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(entry) = map.get(&vm_id) else {
                        continue;
                    };
                    if !self.is_entry_alive(entry) {
                        let removed = map.remove(&vm_id);
                        drop(map);
                        // Allow bounded terminal draining for graceful shutdowns while
                        // promptly reaping hubs from genuine out-of-band crashes (P2-3 + Round 15 P2-1).
                        self.reap_dead_vm_hub(&vm_id);
                        if let Some(removed) = removed {
                            let _ = self.backend.force_kill(&removed.handle);
                            if let Some(ref root_clone) = removed.disposable_root_path {
                                let _ = fs::remove_file(root_clone);
                            }
                            drop(removed);
                        }
                        continue;
                    }
                    let hub_active =
                        self.hub_active_clients_with_transports(&vm_id, entry.active_transports);
                    let legacy_exclusive = is_exclusive_session_lock_held_by_other(
                        &entry.spec.layers.home_disk_path,
                        session_owner_token,
                    );
                    let active_connections = hub_active.max(usize::from(legacy_exclusive));
                    let has_unpreserved_projection =
                        read_unpreserved_projection_marker(&entry.spec.layers.home_disk_path)
                            .is_some();
                    out.push(WarmVmInfo {
                        vm_id: entry.handle.vm_id.clone(),
                        runtime_id: entry.handle.runtime_id.clone(),
                        state: "Running".to_string(),
                        generation_id: Some(entry.spec.generation_id.clone()),
                        regional_profile: entry.spec.regional_profile.clone(),
                        spec_digest: entry.spec_digest.clone(),
                        active_connections,
                        activity_known: true,
                        last_used_unix: entry.last_used_unix,
                        prewarmed: entry.prewarmed,
                        has_unpreserved_projection,
                        control_endpoint: Some(entry.handle.control_endpoint.clone()),
                        home_disk_path: Some(entry.spec.layers.home_disk_path.clone()),
                    });
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    // Lifecycle transition in progress on this VM; report it live
                    // conservatively without probing/reaping.
                    let map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = map.get(&vm_id) {
                        let hub_active = self
                            .hub_active_clients_with_transports(&vm_id, entry.active_transports);
                        let legacy_exclusive = is_exclusive_session_lock_held_by_other(
                            &entry.spec.layers.home_disk_path,
                            session_owner_token,
                        );
                        let active_connections = hub_active.max(usize::from(legacy_exclusive));
                        let has_unpreserved_projection =
                            read_unpreserved_projection_marker(&entry.spec.layers.home_disk_path)
                                .is_some();
                        out.push(WarmVmInfo {
                            vm_id: entry.handle.vm_id.clone(),
                            runtime_id: entry.handle.runtime_id.clone(),
                            state: "Running".to_string(),
                            generation_id: Some(entry.spec.generation_id.clone()),
                            regional_profile: entry.spec.regional_profile.clone(),
                            spec_digest: entry.spec_digest.clone(),
                            active_connections,
                            activity_known: true,
                            last_used_unix: entry.last_used_unix,
                            prewarmed: entry.prewarmed,
                            has_unpreserved_projection,
                            control_endpoint: Some(entry.handle.control_endpoint.clone()),
                            home_disk_path: Some(entry.spec.layers.home_disk_path.clone()),
                        });
                    }
                }
                Err(std::sync::TryLockError::Poisoned(_)) => continue,
            }
        }

        // Include persisted-but-not-yet-running entries as `Prewarming` when
        // actively booting in the prewarm worker, or `Persisted` otherwise.
        let in_flight = self
            .prewarming_vms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let reg = self.warm_registry.lock().unwrap_or_else(|e| e.into_inner());
        for (vm_id, rec) in &reg.vms {
            if out.iter().any(|w| w.vm_id == *vm_id) {
                continue;
            }
            let digest = unix_account_vm_spec_digest(&rec.spec).unwrap_or_default();
            let state = if in_flight.contains(vm_id) {
                "Prewarming"
            } else {
                "Persisted"
            };
            let has_unpreserved_projection =
                read_unpreserved_projection_marker(&rec.spec.layers.home_disk_path).is_some();
            out.push(WarmVmInfo {
                vm_id: vm_id.clone(),
                runtime_id: String::new(),
                state: state.to_string(),
                generation_id: Some(rec.spec.generation_id.clone()),
                regional_profile: rec.spec.regional_profile.clone(),
                spec_digest: digest,
                active_connections: 0,
                activity_known: true,
                last_used_unix: rec.updated_at_unix,
                prewarmed: false,
                has_unpreserved_projection,
                control_endpoint: None,
                home_disk_path: Some(rec.spec.layers.home_disk_path.clone()),
            });
        }
        out.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        Ok(out)
    }

    fn handle_quiesce(self: &Arc<Self>, enable: bool) -> UnixVmHostResponse {
        if !enable {
            self.admissions_quiesced.store(false, Ordering::Release);
            return UnixVmHostResponse::Ok;
        }
        self.admissions_quiesced.store(true, Ordering::Release);
        // Drain every in-flight EnsureVm / prewarm before verifying zero live VMs.
        let _drain_guard = self
            .admissions_gate
            .write()
            .unwrap_or_else(|e| e.into_inner());
        match self.list_vms(None) {
            Ok(vms) => {
                let marked: Vec<&str> = vms
                    .iter()
                    .filter(|v| v.has_unpreserved_projection)
                    .map(|v| v.vm_id.as_str())
                    .collect();
                let active: usize = vms.iter().map(|v| v.active_connections).sum();
                let running: Vec<&str> = vms
                    .iter()
                    .filter(|v| {
                        v.state.eq_ignore_ascii_case("Running")
                            || v.state.eq_ignore_ascii_case("Prewarming")
                    })
                    .map(|v| v.vm_id.as_str())
                    .collect();
                if !marked.is_empty() || active > 0 || !running.is_empty() {
                    self.admissions_quiesced.store(false, Ordering::Release);
                    return UnixVmHostResponse::Error {
                        message: format!(
                            "cannot quiesce unix vmhost: active_sessions={active}, running_vms=[{}], projection_markers=[{}]; run `berth vm stop --all` first or pass --force",
                            running.join(", "),
                            marked.join(", ")
                        ),
                    };
                }
                UnixVmHostResponse::Ok
            }
            Err(err) => {
                self.admissions_quiesced.store(false, Ordering::Release);
                UnixVmHostResponse::Error { message: err }
            }
        }
    }

    fn shutdown_all_for_daemon_exit(&self) {
        let entries: Vec<ManagedUnixDaemonVm> = {
            let mut map = self.vms.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, v)| v).collect()
        };
        let mut preserved_active_hub_ids = BTreeSet::new();
        for entry in entries {
            // Never destroy a warm VM with an active session or unresolved
            // volatile projection marker during daemon exit; preserve its
            // disposable root clone, guest process, and any active upstream hub!
            let active_hub_clients = self
                .hub_active_clients_with_transports(&entry.handle.vm_id, entry.active_transports);
            let has_marker =
                read_unpreserved_projection_marker(&entry.spec.layers.home_disk_path).is_some();
            let other_session_lock =
                is_session_lock_held_by_other(&entry.spec.layers.home_disk_path, None);
            if active_hub_clients > 0 || has_marker || other_session_lock {
                tracing::error!(
                    vm_id = %entry.handle.vm_id,
                    active_hub_clients,
                    has_marker,
                    other_session_lock,
                    "preserving running warm VM on daemon exit because active session or unpreserved projection marker is present"
                );
                // Do NOT tear down an upstream VmMuxHub that still has active
                // client sessions (which would abort guest FUSE & drain sessions!).
                if active_hub_clients > 0 {
                    preserved_active_hub_ids.insert(entry.handle.vm_id.clone());
                } else {
                    self.close_hub(&entry.handle.vm_id);
                }
                drop(entry);
                continue;
            }
            // For real hypervisor guests (non-memory://), require explicit guest
            // `__shutdown_ready__` confirmation before terminating on SIGTERM/SIGINT
            // so in-flight guest projection recovery is never silently destroyed.
            // If an idle VmMuxHub is open for this VM, route Shutdown directly
            // through it so `berth-guestd` is never deadlocked waiting on the
            // existing upstream connection.
            if !entry.handle.control_endpoint.starts_with("memory://") {
                let existing_hub = {
                    let map = self.hubs.lock().unwrap_or_else(|e| e.into_inner());
                    map.get(&entry.handle.vm_id).and_then(|(rid, hub)| {
                        (rid == &entry.handle.runtime_id && !hub.is_upstream_closed())
                            .then(|| Arc::clone(hub))
                    })
                };
                let confirmed = if let Some(hub) = existing_hub {
                    let ok = confirm_unix_guest_shutdown_via_hub(
                        &self.rt,
                        &hub,
                        &entry.handle,
                        &entry.spec.layers.home_disk_path,
                    );
                    if hub.active_clients() == 0 {
                        self.close_hub(&entry.handle.vm_id);
                    } else {
                        preserved_active_hub_ids.insert(entry.handle.vm_id.clone());
                    }
                    ok
                } else {
                    self.close_hub(&entry.handle.vm_id);
                    confirm_unix_guest_shutdown_before_exit(
                        self.backend.name(),
                        &entry.handle,
                        &entry.spec.layers.home_disk_path,
                    )
                };
                if !confirmed {
                    tracing::error!(
                        vm_id = %entry.handle.vm_id,
                        "guest did not confirm safe __shutdown_ready__ during daemon exit; preserving VM intact"
                    );
                    drop(entry);
                    continue;
                }
            } else {
                self.close_hub(&entry.handle.vm_id);
            }
            let stop_res = self
                .backend
                .shutdown_graceful(&entry.handle, false, Duration::from_secs(5))
                .or_else(|_| self.backend.force_kill(&entry.handle));
            if stop_res.is_ok() {
                remove_unix_child_pid_file(&entry.spec.runtime_dir);
                if let Some(ref root_clone) = entry.disposable_root_path {
                    let _ = fs::remove_file(root_clone);
                }
            } else {
                tracing::warn!(
                    vm_id = %entry.handle.vm_id,
                    "failed confirming VM termination on daemon exit; retaining pid/clone artifacts"
                );
            }
            drop(entry);
        }
        // Close ONLY idle leftover hubs cleanly on daemon exit; never tear down
        // any hub still actively serving live client sessions.
        let leftover: Vec<Arc<berth_protocol::VmMuxHub>> = {
            let mut map = self.hubs.lock().unwrap_or_else(|e| e.into_inner());
            let idle_keys: Vec<String> = map
                .iter()
                .filter(|(k, (_, hub))| {
                    !preserved_active_hub_ids.contains(*k) && hub.active_clients() == 0
                })
                .map(|(k, _)| k.clone())
                .collect();
            idle_keys
                .into_iter()
                .filter_map(|k| map.remove(&k).map(|(_, hub)| hub))
                .collect()
        };
        for hub in leftover {
            self.rt.block_on(hub.close());
        }
    }

    fn upsert_warm_registry(&self, vm_id: &str, spec: &AccountVmSpec) -> Result<(), VmError> {
        if let Some(ref load_err) = self.registry_load_error {
            return Err(VmError::Backend {
                backend: "unix-vmhost",
                message: format!(
                    "warm VM registry '{}' failed to load on startup ({load_err}); refusing to overwrite until repaired or removed",
                    self.warm_registry_path.display()
                ),
            });
        }
        let mut reg = self.warm_registry.lock().unwrap_or_else(|e| e.into_inner());
        let prev = reg.vms.get(vm_id).cloned();
        reg.upsert(vm_id.to_string(), spec.clone(), now_unix_secs());
        if let Err(err) = reg.save_atomic(&self.warm_registry_path) {
            if let Some(old) = prev {
                reg.vms.insert(vm_id.to_string(), old);
            } else {
                reg.vms.remove(vm_id);
            }
            tracing::warn!(
                vm_id,
                path = %self.warm_registry_path.display(),
                error = %err,
                "failed saving Unix warm VM registry"
            );
            return Err(err);
        }
        Ok(())
    }

    fn remove_warm_registry(&self, vm_id: &str) -> Result<bool, VmError> {
        if let Some(ref load_err) = self.registry_load_error {
            return Err(VmError::Backend {
                backend: "unix-vmhost",
                message: format!(
                    "warm VM registry '{}' failed to load on startup ({load_err}); refusing to overwrite until repaired or removed",
                    self.warm_registry_path.display()
                ),
            });
        }
        let mut reg = self.warm_registry.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = reg.vms.remove(vm_id) else {
            return Ok(false);
        };
        if let Err(err) = reg.save_atomic(&self.warm_registry_path) {
            reg.vms.insert(vm_id.to_string(), prev);
            return Err(err);
        }
        Ok(true)
    }
}

/// Records the hypervisor child PID inside `<runtime_dir>/vmhost-child.pid`
/// so a replacement Unix daemon started after an abrupt crash (`SIGKILL`) can
/// safely detect and reconcile any surviving orphaned hypervisor process BEFORE
/// clearing sockets or acquiring `<home>.lock`.
/// Scans `runtime_dir` for ANY actively connectable Unix domain socket
/// (`<vm_id>-api.sock`, `<vm_id>-vsock.sock`, `vz-ctl.sock`, `vsock.sock`, etc.)
/// so surviving Firecracker or Apple VZ hypervisors are reliably detected before
/// cloning writable roots or removing persisted registry records.
#[cfg(unix)]
pub(crate) fn has_live_hypervisor_socket_in(runtime_dir: &Path) -> bool {
    use std::os::unix::net::UnixStream;
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "sock") && UnixStream::connect(&p).is_ok() {
            return true;
        }
    }
    false
}

/// Sends graceful `ControlMessage::Shutdown` through an already-open idle
/// `VmMuxHub` and requires explicit `__shutdown_ready__` confirmation.
#[cfg(unix)]
fn confirm_unix_guest_shutdown_via_hub(
    rt: &tokio::runtime::Runtime,
    hub: &Arc<berth_protocol::VmMuxHub>,
    handle: &VmHandle,
    home_disk_path: &Path,
) -> bool {
    rt.block_on(async {
        let (client_io, hub_io) = tokio::io::duplex(64 * 1024);
        let hub_clone = Arc::clone(hub);
        let serve_task = tokio::spawn(async move {
            let _ = hub_clone.serve_client(hub_io).await;
        });
        let transport = GuestTransport::new(berth_protocol::StreamMux::new_client(client_io));
        let sent = tokio::time::timeout(
            Duration::from_secs(3),
            transport.send_control(berth_protocol::ControlMessage::Shutdown {
                grace_ms: 2_000,
                fstrim: true,
            }),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        if !sent {
            transport.close().await;
            let _ = serve_task.await;
            return false;
        }
        let outcome = transport
            .wait_for_shutdown_confirmed_or_refused_outcome(Duration::from_secs(16))
            .await;
        if outcome.is_ok() {
            let _ = transport.wait_for_closed(Duration::from_secs(2)).await;
        }
        transport.close().await;
        let _ = serve_task.await;
        if let Err(crate::vm::transport::ShutdownWaitError::UnpreservedData(ref reason)) = outcome {
            let _ = crate::vm::write_unpreserved_projection_marker_with_runtime(
                home_disk_path,
                &handle.vm_id,
                Some(&handle.runtime_id),
                reason,
            );
        }
        outcome.is_ok()
    })
}

/// Sends graceful `ControlMessage::Shutdown` to a Unix guest and requires
/// explicit `__shutdown_ready__` confirmation before daemon-exit termination.
#[cfg(unix)]
fn confirm_unix_guest_shutdown_before_exit(
    backend_name: &str,
    handle: &VmHandle,
    home_disk_path: &Path,
) -> bool {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return false;
    };
    rt.block_on(async {
        let tr = match backend_name {
            "apple-vz" => AppleVzBackend::open_transport_uds(handle),
            "firecracker" => FirecrackerBackend::open_transport_uds(handle),
            _ => return false,
        };
        let Ok(transport) = tr else {
            return false;
        };
        let sent = tokio::time::timeout(
            Duration::from_secs(3),
            transport.send_control(berth_protocol::ControlMessage::Shutdown {
                grace_ms: 2_000,
                fstrim: true,
            }),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        if !sent {
            transport.close().await;
            return false;
        }
        let outcome = transport
            .wait_for_shutdown_confirmed_or_refused(Duration::from_secs(16))
            .await;
        let refusal = transport.unpreserved_data_refusal();
        if outcome.is_ok() {
            let _ = transport.wait_for_closed(Duration::from_secs(2)).await;
        }
        transport.close().await;
        if let Some(reason) = refusal {
            let _ = crate::vm::write_unpreserved_projection_marker_with_runtime(
                home_disk_path,
                &handle.vm_id,
                Some(&handle.runtime_id),
                &reason,
            );
        }
        outcome.is_ok()
    })
}

#[cfg(unix)]
fn record_unix_child_pid_file(runtime_dir: &Path, pid: u32, backend_name: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = fs::create_dir_all(runtime_dir);
    let path = runtime_dir.join("vmhost-child.pid");
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true).mode(0o600);
    if let Ok(mut f) = opts.open(&path) {
        let _ = writeln!(f, "{pid}");
        let _ = writeln!(f, "{backend_name}");
    }
}

#[cfg(unix)]
fn remove_unix_child_pid_file(runtime_dir: &Path) {
    let _ = fs::remove_file(runtime_dir.join("vmhost-child.pid"));
}

#[cfg(unix)]
fn process_matches_hypervisor_backend(pid: u32, expected_backend: &str) -> bool {
    let expected_exe = match expected_backend {
        "firecracker" => "firecracker",
        "apple-vz" => "berth-vz",
        _ => return false,
    };
    #[cfg(target_os = "linux")]
    if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
        return comm.trim() == expected_exe;
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .stdin(std::process::Stdio::null())
        .output()
        && out.status.success()
    {
        let comm = String::from_utf8_lossy(&out.stdout);
        return Path::new(comm.trim())
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == expected_exe);
    }
    false
}

/// Inspects any leftover `<runtime_dir>/vmhost-child.pid` files on daemon
/// startup without sending destructive signals (preserving surviving guests and
/// volatile projection data; live sockets cause `ensure_vm` to fail closed with
/// `LockConflict` until explicitly stopped). Removes only confirmed-dead PID files.
#[cfg(unix)]
fn reconcile_orphaned_unix_children(reg: &UnixWarmVmRegistryFile) {
    for rec in reg.vms.values() {
        let pid_path = rec.spec.runtime_dir.join("vmhost-child.pid");
        let Ok(raw) = fs::read_to_string(&pid_path) else {
            continue;
        };
        let mut lines = raw.lines();
        let Some(pid) = lines.next().and_then(|l| l.trim().parse::<u32>().ok()) else {
            let _ = fs::remove_file(&pid_path);
            continue;
        };
        let expected_backend = lines.next().unwrap_or("").trim();
        if pid > 1 && process_matches_hypervisor_backend(pid, expected_backend) {
            tracing::warn!(
                vm_id = %rec.vm_id,
                pid,
                backend = expected_backend,
                "detected surviving hypervisor child from prior daemon exit; preserving guest intact (stop it cleanly before re-booting)"
            );
            continue;
        }
        let _ = fs::remove_file(&pid_path);
    }
}

/// Runs the persistent Unix warm-VM host daemon until `stop_flag` becomes `true`
/// (or SIGTERM/SIGINT arrives when `install_signal_handlers == true`).
#[cfg(unix)]
pub fn run_unix_vmhost_daemon(
    backend: Arc<dyn VmBackend>,
    cfg: UnixVmHostDaemonConfig,
    stop_flag: Arc<AtomicBool>,
    install_signal_handlers: bool,
) -> Result<(), VmError> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    if let Some(parent) = cfg.lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&cfg.lock_path)?;
    lock_file.try_lock().map_err(|_| {
        VmError::LockConflict(format!(
            "another berth-vmhost Unix daemon already holds {}",
            cfg.lock_path.display()
        ))
    })?;
    let _singleton_lock_guard = lock_file;

    if let Some(parent) = cfg.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        if parent != Path::new("/tmp") {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&cfg.socket_path) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(&cfg.socket_path);
        } else {
            return Err(VmError::InvalidConfig(format!(
                "refusing to overwrite existing non-socket path '{}'",
                cfg.socket_path.display()
            )));
        }
    }

    let tmp_sock = cfg.socket_path.with_file_name(format!(
        ".vmhost.{}.{}.sock",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let use_atomic_rename = tmp_sock.to_string_lossy().len() <= 100;
    let bind_path = if use_atomic_rename {
        &tmp_sock
    } else {
        &cfg.socket_path
    };
    let _ = fs::remove_file(bind_path);

    let listener = UnixListener::bind(bind_path)?;
    fs::set_permissions(bind_path, fs::Permissions::from_mode(0o600))?;
    if use_atomic_rename && let Err(err) = fs::rename(&tmp_sock, &cfg.socket_path) {
        let _ = fs::remove_file(&tmp_sock);
        return Err(err.into());
    }
    listener.set_nonblocking(true)?;

    if install_signal_handlers {
        let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop_flag));
        let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop_flag));
    }

    let (warm_registry, registry_load_error) = match UnixWarmVmRegistryFile::load(
        &cfg.warm_registry_path,
    ) {
        Ok(reg) => (reg, None),
        Err(err) => {
            tracing::warn!(
                path = %cfg.warm_registry_path.display(),
                error = %err,
                "failed loading Unix warm VM registry; disabling registry writes and startup pre-warm until repaired"
            );
            (UnixWarmVmRegistryFile::default(), Some(err.to_string()))
        }
    };

    if registry_load_error.is_none() {
        reconcile_orphaned_unix_children(&warm_registry);
    }

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| VmError::Backend {
                backend: "unix-vmhost",
                message: format!("create multi-thread tokio runtime for VmMuxHub: {e}"),
            })?,
    );

    let state = Arc::new(UnixDaemonState {
        backend,
        rt,
        hubs: Mutex::new(HashMap::new()),
        vms: Mutex::new(HashMap::new()),
        vm_locks: Mutex::new(BTreeMap::new()),
        warm_registry_path: cfg.warm_registry_path.clone(),
        warm_registry: Mutex::new(warm_registry),
        registry_load_error,
        prewarming_vms: Arc::new(Mutex::new(BTreeSet::new())),
        admissions_gate: RwLock::new(()),
        admissions_quiesced: AtomicBool::new(false),
        stop_flag: Arc::clone(&stop_flag),
    });

    let mut worker_threads: Vec<std::thread::JoinHandle<()>> = Vec::new();

    if !cfg.no_prewarm && cfg.max_prewarm > 0 && state.registry_load_error.is_none() {
        let prewarm_state = Arc::clone(&state);
        let prewarm_stop = Arc::clone(&stop_flag);
        let max_prewarm = cfg.max_prewarm;
        worker_threads.push(std::thread::spawn(move || {
            let records = prewarm_state
                .warm_registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ordered_for_prewarm(max_prewarm);
            for snapshot_record in records {
                if prewarm_stop.load(Ordering::Acquire) {
                    break;
                }
                let _adm = prewarm_state
                    .admissions_gate
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                if prewarm_state.admissions_quiesced.load(Ordering::Acquire) {
                    break;
                }
                let lock = prewarm_state.vm_lock(&snapshot_record.vm_id);
                let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                if prewarm_stop.load(Ordering::Acquire) {
                    break;
                }
                // Revalidate membership and latest spec under the per-VM lock so
                // a VM stopped via ShutdownVm while queued is NEVER resurrected.
                let record = {
                    let reg = prewarm_state
                        .warm_registry
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    match reg.vms.get(&snapshot_record.vm_id) {
                        Some(current) => current.clone(),
                        None => {
                            tracing::info!(
                                vm_id = %snapshot_record.vm_id,
                                "skipping startup pre-warm; VM was removed from warm registry"
                            );
                            continue;
                        }
                    }
                };
                let files_ok = record.spec.layers.kernel_path.is_file()
                    && record.spec.layers.base_layer_path.is_file()
                    && record.spec.layers.agents_layer_path.is_file()
                    && record.spec.layers.home_disk_path.is_file();
                if !files_ok {
                    tracing::warn!(
                        vm_id = %record.vm_id,
                        "skipping startup pre-warm for persisted VM with missing image/disk files"
                    );
                    continue;
                }
                let _in_flight =
                    UnixPrewarmInFlightGuard::enter(&prewarm_state.prewarming_vms, &record.vm_id);
                let resp = prewarm_state.handle_ensure_vm(&record.spec, false, false, true, None);
                match resp {
                    UnixVmHostResponse::VmReady {
                        handle,
                        reused_warm,
                    } => {
                        tracing::info!(
                            vm_id = %handle.vm_id,
                            runtime_id = %handle.runtime_id,
                            reused_warm,
                            "startup pre-warm ready"
                        );
                    }
                    UnixVmHostResponse::Error { message } => {
                        tracing::warn!(
                            vm_id = %record.vm_id,
                            error = %message,
                            "startup pre-warm failed"
                        );
                    }
                    _ => {}
                }
            }
        }));
    }

    tracing::info!(
        socket = %cfg.socket_path.display(),
        backend = state.backend.name(),
        "berth unix vmhost daemon listening"
    );

    while !stop_flag.load(Ordering::Acquire) {
        worker_threads.retain(|h| !h.is_finished());
        match listener.accept() {
            Ok((mut stream, _)) => {
                let st = Arc::clone(&state);
                worker_threads.push(std::thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    // Short read timeout allows worker threads to notice `stop_flag`
                    // within 250ms instead of hanging 60s on idle client connections.
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    while !st.stop_flag.load(Ordering::Acquire) {
                        let req = match read_unix_vmhost_frame_cancellable::<UnixVmHostRequest>(
                            &mut stream,
                            &st.stop_flag,
                            Duration::from_secs(30),
                        ) {
                            Ok(Some(r)) => r,
                            Ok(None) => break,
                            Err(_) => break,
                        };
                        if st.stop_flag.load(Ordering::Acquire) {
                            let _ = write_unix_vmhost_frame(
                                &mut stream,
                                &UnixVmHostResponse::Error {
                                    message: "unix vmhost daemon is shutting down".to_string(),
                                },
                            );
                            break;
                        }
                        let resp = match req {
                            UnixVmHostRequest::Ping { nonce } => UnixVmHostResponse::Pong {
                                nonce,
                                backend_name: st.backend.name().to_string(),
                                pid: std::process::id(),
                                features: UNIX_VMHOST_FEATURES
                                    .iter()
                                    .map(|s| (*s).to_string())
                                    .collect(),
                            },
                            UnixVmHostRequest::Probe => UnixVmHostResponse::Probe {
                                capabilities: UnixHostCapabilities::from(st.backend.probe_host()),
                            },
                            UnixVmHostRequest::EnsureVm {
                                spec,
                                recycle_if_idle,
                                persist_warm,
                                session_owner_token,
                            } => {
                                let _adm =
                                    st.admissions_gate.read().unwrap_or_else(|e| e.into_inner());
                                if st.admissions_quiesced.load(Ordering::Acquire) {
                                    UnixVmHostResponse::Error {
                                        message:
                                            "unix vmhost daemon is quiesced for service uninstall"
                                                .to_string(),
                                    }
                                } else {
                                    let lock = st.vm_lock(&spec.vm_id);
                                    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                                    st.handle_ensure_vm(
                                        &spec,
                                        recycle_if_idle,
                                        persist_warm,
                                        false,
                                        session_owner_token.as_deref(),
                                    )
                                }
                            }
                            UnixVmHostRequest::OpenTransport {
                                vm_id,
                                expected_runtime_id,
                            } => {
                                let lock = st.vm_lock(&vm_id);
                                let prepared = {
                                    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                                    st.prepare_hub_for_client(
                                        &vm_id,
                                        expected_runtime_id.as_deref(),
                                    )
                                };
                                match prepared {
                                    Ok((runtime_id, hub, reservation, _transport_guard)) => {
                                        let ready = UnixVmHostResponse::StreamReady {
                                            vm_id: vm_id.clone(),
                                            runtime_id,
                                            features: UNIX_VMHOST_FEATURES
                                                .iter()
                                                .map(|s| (*s).to_string())
                                                .collect(),
                                        };
                                        if write_unix_vmhost_frame(&mut stream, &ready).is_err() {
                                            break;
                                        }
                                        let _ = stream.set_read_timeout(None);
                                        let _ = stream.set_write_timeout(None);
                                        if stream.set_nonblocking(true).is_err() {
                                            break;
                                        }
                                        // Do NOT cancel `hub.serve_reserved_client` when `stop_flag`
                                        // is set: daemon shutdown removes the listening socket to
                                        // quiesce new admissions and defers exiting until active
                                        // sessions finish cleanly, keeping upstream transport alive!
                                        st.rt.block_on(async {
                                            let Ok(async_stream) =
                                                tokio::net::UnixStream::from_std(stream)
                                            else {
                                                return;
                                            };
                                            let _ = hub
                                                .serve_reserved_client(reservation, async_stream)
                                                .await;
                                        });
                                        break;
                                    }
                                    Err(message) => UnixVmHostResponse::Error { message },
                                }
                            }
                            UnixVmHostRequest::ConfigureMemory { handle, policy } => {
                                match st.backend.configure_memory(&handle, &policy) {
                                    Ok(()) => UnixVmHostResponse::Ok,
                                    Err(err) => UnixVmHostResponse::Error {
                                        message: err.to_string(),
                                    },
                                }
                            }
                            UnixVmHostRequest::ShutdownVm {
                                vm_id,
                                fstrim,
                                grace_ms,
                                force,
                                persisted_only,
                                session_owner_token,
                                expected_runtime_id,
                            } => {
                                let lock = st.vm_lock(&vm_id);
                                let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                                st.handle_shutdown_vm(
                                    &vm_id,
                                    fstrim,
                                    Duration::from_millis(grace_ms.max(1000)),
                                    force,
                                    persisted_only,
                                    session_owner_token.as_deref(),
                                    expected_runtime_id.as_deref(),
                                )
                            }
                            UnixVmHostRequest::ListVms {
                                session_owner_token,
                            } => match st.list_vms(session_owner_token.as_deref()) {
                                Ok(vms) => UnixVmHostResponse::VmList { vms },
                                Err(message) => UnixVmHostResponse::Error { message },
                            },
                            UnixVmHostRequest::Quiesce { enable } => st.handle_quiesce(enable),
                        };
                        if write_unix_vmhost_frame(&mut stream, &resp).is_err() {
                            break;
                        }
                    }
                }));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                tracing::warn!(error = %err, "unix vmhost accept error");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let _ = fs::remove_file(&cfg.socket_path);
    drop(listener);
    // Join all in-flight worker, active-transport, and pre-warm threads BEFORE
    // draining/shutting down VMs so active sessions finish cleanly without
    // severing their upstream `VmMuxHub` transport!
    for handle in worker_threads {
        let _ = handle.join();
    }
    state.shutdown_all_for_daemon_exit();
    Ok(())
}

#[cfg(not(unix))]
pub fn run_unix_vmhost_daemon(
    _backend: Arc<dyn VmBackend>,
    _cfg: UnixVmHostDaemonConfig,
    _stop_flag: Arc<AtomicBool>,
    _install_signal_handlers: bool,
) -> Result<(), VmError> {
    Err(VmError::HostUnsupported {
        backend: "unix-vmhost",
        reason: "Unix warm-VM host daemon is only supported on macOS and Linux".into(),
    })
}

/// Summary returned by [`probe_unix_vmhost_socket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixVmHostPingInfo {
    pub backend_name: String,
    pub pid: u32,
    pub warm_vm: bool,
    pub multi_session: bool,
    pub workflow_sync_truncated: bool,
}

/// Probes whether a live Unix warm-VM daemon is listening on `socket_path`.
#[cfg(unix)]
pub fn probe_unix_vmhost_socket(socket_path: &Path) -> Option<UnixVmHostPingInfo> {
    use std::os::unix::net::UnixStream;

    if !socket_path.exists() {
        return None;
    }
    let mut stream = UnixStream::connect(socket_path).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(750)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_millis(750)))
        .ok();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    write_unix_vmhost_frame(
        &mut stream,
        &UnixVmHostRequest::Ping {
            nonce: nonce.clone(),
        },
    )
    .ok()?;
    match read_unix_vmhost_frame::<_, UnixVmHostResponse>(&mut stream).ok()?? {
        UnixVmHostResponse::Pong {
            nonce: got,
            backend_name,
            pid,
            features,
        } if got == nonce => Some(UnixVmHostPingInfo {
            backend_name,
            pid,
            warm_vm: features.iter().any(|f| f == "warm_vm"),
            multi_session: features.iter().any(|f| f == "multi_session"),
            workflow_sync_truncated: features.iter().any(|f| f == "workflow_sync_truncated"),
        }),
        _ => None,
    }
}

#[cfg(not(unix))]
pub fn probe_unix_vmhost_socket(_socket_path: &Path) -> Option<UnixVmHostPingInfo> {
    None
}

#[cfg(test)]
type TransportOverrideFn = Arc<dyn Fn(&VmHandle) -> Result<GuestTransport, VmError> + Send + Sync>;

/// Client [`VmBackend`] talking to a persistent local `berth vm service run`
/// daemon over `<state_dir>/vm/vmhost.sock`.
pub struct UnixVmHostBackend {
    backend_name: &'static str,
    socket_path: PathBuf,
    #[cfg_attr(not(unix), allow(dead_code))]
    rpc_timeout: Duration,
    ping_cache: Mutex<Option<UnixVmHostPingInfo>>,
    #[cfg(test)]
    transport_override: Option<TransportOverrideFn>,
}

impl UnixVmHostBackend {
    pub fn new(backend_name: &'static str, socket_path: PathBuf) -> Self {
        Self {
            backend_name,
            socket_path,
            rpc_timeout: Duration::from_secs(30),
            ping_cache: Mutex::new(None),
            #[cfg(test)]
            transport_override: None,
        }
    }

    fn probe_cached_ping(&self) -> Option<UnixVmHostPingInfo> {
        // Round 13 P1-1: Always probe the live local Unix socket (<0.1ms) rather
        // than returning a stale cached capability across daemon upgrades, so
        // `supports_multi_session_vmhost()`, `confirmed_single_session_vmhost()`,
        // and `open_transport()` all immediately observe a restarted daemon!
        let info = probe_unix_vmhost_socket(&self.socket_path)?;
        if let Ok(mut guard) = self.ping_cache.lock() {
            *guard = Some(info.clone());
        }
        Some(info)
    }

    #[cfg(test)]
    pub fn with_transport_override(mut self, f: TransportOverrideFn) -> Self {
        self.transport_override = Some(f);
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn send_rpc(&self, req: &UnixVmHostRequest) -> Result<UnixVmHostResponse, VmError> {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;

            let mut stream =
                UnixStream::connect(&self.socket_path).map_err(|e| VmError::Backend {
                    backend: self.backend_name,
                    message: format!(
                        "connect unix vmhost socket {}: {e}",
                        self.socket_path.display()
                    ),
                })?;
            stream.set_read_timeout(Some(self.rpc_timeout)).ok();
            stream.set_write_timeout(Some(self.rpc_timeout)).ok();
            write_unix_vmhost_frame(&mut stream, req)?;
            read_unix_vmhost_frame(&mut stream)?.ok_or_else(|| VmError::Backend {
                backend: self.backend_name,
                message: "unix vmhost daemon closed socket before replying".into(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(VmError::HostUnsupported {
                backend: self.backend_name,
                reason: "UnixVmHostBackend is only supported on macOS and Linux".into(),
            })
        }
    }

    pub fn list_warm_vms(&self) -> Result<Vec<WarmVmInfo>, VmError> {
        self.list_warm_vms_for_owner(None)
    }

    pub fn list_warm_vms_for_owner(
        &self,
        session_owner_token: Option<&str>,
    ) -> Result<Vec<WarmVmInfo>, VmError> {
        match self.send_rpc(&UnixVmHostRequest::ListVms {
            session_owner_token: session_owner_token.map(str::to_string),
        })? {
            UnixVmHostResponse::VmList { vms } => Ok(vms),
            UnixVmHostResponse::Error { message } => Err(VmError::Backend {
                backend: self.backend_name,
                message,
            }),
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected unix vmhost ListVms response: {other:?}"),
            }),
        }
    }

    pub fn quiesce(&self, enable: bool) -> Result<(), VmError> {
        match self.send_rpc(&UnixVmHostRequest::Quiesce { enable })? {
            UnixVmHostResponse::Ok => Ok(()),
            UnixVmHostResponse::Error { message } => Err(VmError::LockConflict(message)),
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected unix vmhost Quiesce response: {other:?}"),
            }),
        }
    }
}

fn warm_vm_disabled_by_env() -> bool {
    std::env::var("BERTH_VM_NO_WARM")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

impl VmBackend for UnixVmHostBackend {
    fn name(&self) -> &'static str {
        self.backend_name
    }

    fn supports_persistent_warm_vm(&self) -> bool {
        !warm_vm_disabled_by_env()
    }

    fn supports_multi_session_vmhost(&self) -> bool {
        self.supports_persistent_warm_vm()
            && self.probe_cached_ping().is_some_and(|p| p.multi_session)
    }

    fn acquisition_strategy_snapshot(&self) -> Result<crate::vm::VmHostStrategySnapshot, VmError> {
        let info = self.probe_cached_ping().ok_or_else(|| VmError::Backend {
            backend: self.backend_name,
            message: format!(
                "unix vmhost capability probe failed on {} before acquisition; aborting cleanly without mutating locks or pins",
                self.socket_path.display()
            ),
        })?;
        let persistent_warm = self.supports_persistent_warm_vm();
        Ok(crate::vm::VmHostStrategySnapshot {
            persistent_warm,
            multi_session_vmhost: persistent_warm && info.multi_session,
            owns_vm_lifetime_disk_lock: true,
            manages_writable_root_clone: persistent_warm,
        })
    }

    fn confirmed_single_session_vmhost(&self) -> bool {
        // Round 12 P1-2: Always revalidate live capabilities over the socket so a
        // cached legacy single-session capability can NEVER survive a daemon restart
        // that upgrades the socket to a multi-session `berth` daemon!
        match probe_unix_vmhost_socket(&self.socket_path) {
            Some(info) => {
                if let Ok(mut guard) = self.ping_cache.lock() {
                    *guard = Some(info.clone());
                }
                !info.multi_session
            }
            None => false,
        }
    }

    fn manages_writable_root_clone(&self) -> bool {
        self.supports_persistent_warm_vm()
    }

    fn owns_vm_lifetime_disk_lock(&self) -> bool {
        true
    }

    fn list_warm_vms_info(&self) -> Result<Vec<WarmVmInfo>, VmError> {
        self.list_warm_vms()
    }

    fn inspect_warm_vm(&self, vm_id: &str) -> Result<Option<WarmVmInfo>, VmError> {
        self.inspect_warm_vm_for_owner(vm_id, None)
    }

    fn inspect_warm_vm_for_owner(
        &self,
        vm_id: &str,
        session_owner_token: Option<&str>,
    ) -> Result<Option<WarmVmInfo>, VmError> {
        let vms = self.list_warm_vms_for_owner(session_owner_token)?;
        Ok(vms.into_iter().find(|v| v.vm_id == vm_id))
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
        let expected = unix_account_vm_spec_digest(spec)?;
        Ok(!warm.spec_digest.is_empty() && warm.spec_digest == expected)
    }

    fn probe_host(&self) -> HostVmCapabilities {
        match self.send_rpc(&UnixVmHostRequest::Probe) {
            Ok(UnixVmHostResponse::Probe { capabilities }) => {
                let mut capabilities = capabilities.into_host_capabilities(self.backend_name);
                capabilities.details.push(format!(
                    "persistent warm-VM host daemon active ({})",
                    self.socket_path.display()
                ));
                capabilities
            }
            Ok(UnixVmHostResponse::Error { message }) => HostVmCapabilities {
                backend_name: self.backend_name,
                available: false,
                platform: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                kvm_available: false,
                hcs_available: false,
                apple_vz_available: false,
                is_wsl2: false,
                details: vec![format!("unix vmhost probe error: {message}")],
                remediation: Some(message),
            },
            Ok(other) => HostVmCapabilities {
                backend_name: self.backend_name,
                available: false,
                platform: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                kvm_available: false,
                hcs_available: false,
                apple_vz_available: false,
                is_wsl2: false,
                details: vec![format!("unexpected unix vmhost probe response: {other:?}")],
                remediation: Some("Restart `berth vm service`".into()),
            },
            Err(err) => HostVmCapabilities {
                backend_name: self.backend_name,
                available: false,
                platform: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                kvm_available: false,
                hcs_available: false,
                apple_vz_available: false,
                is_wsl2: false,
                details: vec![format!("unix vmhost unreachable: {err}")],
                remediation: Some("Run `berth vm service install`".into()),
            },
        }
    }

    fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
        self.ensure_vm_for_owner(spec, None)
    }

    fn ensure_vm_for_owner(
        &self,
        spec: &AccountVmSpec,
        session_owner_token: Option<&str>,
    ) -> Result<VmHandle, VmError> {
        let warm = self.supports_persistent_warm_vm();
        // Keep `recycle_if_idle: false` so the daemon never silently destroys a
        // drifted running VM without `VmManager` confirming guest `__shutdown_ready__`.
        match self.send_rpc(&UnixVmHostRequest::EnsureVm {
            spec: Box::new(spec.clone()),
            recycle_if_idle: false,
            persist_warm: warm,
            session_owner_token: session_owner_token.map(str::to_string),
        })? {
            UnixVmHostResponse::VmReady { handle, .. } => Ok(handle),
            UnixVmHostResponse::Error { message } => {
                if message.to_ascii_lowercase().contains("is busy") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: self.backend_name,
                        message,
                    })
                }
            }
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected unix vmhost EnsureVm response: {other:?}"),
            }),
        }
    }

    fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
        #[cfg(test)]
        if let Some(ref f) = self.transport_override {
            return f(handle);
        }
        // Round 14 P1-1: Distinguish transient capability probe failures (`None`)
        // from affirmatively confirmed legacy daemons (`multi_session == false`).
        // Direct hypervisor UDS fallback is ONLY permitted after affirmative legacy
        // confirmation (or when persistent warm mode is explicitly disabled).
        let use_hub = if self.supports_persistent_warm_vm() {
            match self.probe_cached_ping() {
                Some(info) => info.multi_session,
                None => {
                    return Err(VmError::Backend {
                        backend: self.backend_name,
                        message: format!(
                            "unix vmhost capability probe failed on {} before open_transport; refusing unsafe direct UDS fallback",
                            self.socket_path.display()
                        ),
                    });
                }
            }
        } else {
            false
        };
        if use_hub {
            #[cfg(unix)]
            {
                use std::os::unix::net::UnixStream as StdUnixStream;

                if tokio::runtime::Handle::try_current().is_err() {
                    return Err(VmError::Backend {
                        backend: self.backend_name,
                        message: "tokio runtime is required to open GuestTransport".into(),
                    });
                }
                let mut stream =
                    StdUnixStream::connect(&self.socket_path).map_err(|e| VmError::Backend {
                        backend: self.backend_name,
                        message: format!(
                            "connect unix vmhost socket {}: {e}",
                            self.socket_path.display()
                        ),
                    })?;
                stream.set_read_timeout(Some(self.rpc_timeout)).ok();
                stream.set_write_timeout(Some(self.rpc_timeout)).ok();
                write_unix_vmhost_frame(
                    &mut stream,
                    &UnixVmHostRequest::OpenTransport {
                        vm_id: handle.vm_id.clone(),
                        expected_runtime_id: (!handle.runtime_id.is_empty())
                            .then(|| handle.runtime_id.clone()),
                    },
                )?;
                let relay_supports_truncated = match read_unix_vmhost_frame::<_, UnixVmHostResponse>(
                    &mut stream,
                )? {
                    Some(UnixVmHostResponse::StreamReady {
                        vm_id: resp_vm_id,
                        runtime_id: resp_runtime_id,
                        features: resp_features,
                    }) => {
                        if resp_vm_id != handle.vm_id
                            || (!handle.runtime_id.is_empty()
                                && resp_runtime_id != handle.runtime_id)
                        {
                            return Err(VmError::LockConflict(format!(
                                "unix vmhost StreamReady identity mismatch (expected vm_id='{}' runtime_id='{}', got vm_id='{}' runtime_id='{}')",
                                handle.vm_id, handle.runtime_id, resp_vm_id, resp_runtime_id
                            )));
                        }
                        resp_features.iter().any(|f| f == "workflow_sync_truncated")
                    }
                    Some(UnixVmHostResponse::Error { message }) => {
                        let lower = message.to_ascii_lowercase();
                        if lower.contains("is busy") || lower.contains("runtime_id mismatch") {
                            return Err(VmError::LockConflict(message));
                        }
                        return Err(VmError::Backend {
                            backend: self.backend_name,
                            message,
                        });
                    }
                    other => {
                        return Err(VmError::Backend {
                            backend: self.backend_name,
                            message: format!(
                                "unexpected unix vmhost OpenTransport response: {other:?}"
                            ),
                        });
                    }
                };
                stream.set_read_timeout(None)?;
                stream.set_write_timeout(None)?;
                stream.set_nonblocking(true)?;
                let async_stream = tokio::net::UnixStream::from_std(stream)?;
                let transport =
                    GuestTransport::new(berth_protocol::StreamMux::new_client(async_stream));
                transport.set_relay_supports_workflow_sync_truncated(relay_supports_truncated);
                return Ok(transport);
            }
            #[cfg(not(unix))]
            {
                return Err(VmError::HostUnsupported {
                    backend: self.backend_name,
                    reason: "UnixVmHostBackend is only supported on macOS and Linux".into(),
                });
            }
        }
        match self.backend_name {
            "apple-vz" => AppleVzBackend::open_transport_uds(handle),
            "firecracker" => FirecrackerBackend::open_transport_uds(handle),
            other => Err(VmError::HostUnsupported {
                backend: self.backend_name,
                reason: format!("unsupported unix vmhost inner backend '{other}'"),
            }),
        }
    }

    fn configure_memory(&self, handle: &VmHandle, policy: &MemoryPolicy) -> Result<(), VmError> {
        policy.validate()?;
        match self.send_rpc(&UnixVmHostRequest::ConfigureMemory {
            handle: handle.clone(),
            policy: policy.clone(),
        })? {
            UnixVmHostResponse::Ok => Ok(()),
            UnixVmHostResponse::Error { message } => Err(VmError::Backend {
                backend: self.backend_name,
                message,
            }),
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected unix vmhost ConfigureMemory response: {other:?}"),
            }),
        }
    }

    fn shutdown_graceful(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
    ) -> Result<(), VmError> {
        self.shutdown_graceful_for_owner(handle, fstrim, grace, None)
    }

    fn shutdown_graceful_for_owner(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
        session_owner_token: Option<&str>,
    ) -> Result<(), VmError> {
        self.shutdown_graceful_outcome_for_owner(handle, fstrim, grace, session_owner_token)
            .map(|_| ())
    }

    fn shutdown_graceful_outcome_for_owner(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
        session_owner_token: Option<&str>,
    ) -> Result<ShutdownOutcome, VmError> {
        let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(5_000);
        match self.send_rpc(&UnixVmHostRequest::ShutdownVm {
            vm_id: handle.vm_id.clone(),
            fstrim,
            grace_ms,
            force: false,
            persisted_only: false,
            session_owner_token: session_owner_token.map(str::to_string),
            expected_runtime_id: (!handle.runtime_id.is_empty()).then(|| handle.runtime_id.clone()),
        })? {
            // Fail closed against legacy daemons that omit `forced`: only clear
            // durable markers when the daemon affirmatively reports `forced == Some(false)`.
            UnixVmHostResponse::VmStopped {
                forced: Some(false),
                ..
            } => Ok(ShutdownOutcome::Graceful),
            UnixVmHostResponse::VmStopped { .. } => Ok(ShutdownOutcome::Forced),
            UnixVmHostResponse::Error { message } => {
                let lower = message.to_ascii_lowercase();
                if lower.contains("is busy") || lower.contains("runtime_id mismatch") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: self.backend_name,
                        message,
                    })
                }
            }
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected unix vmhost ShutdownVm response: {other:?}"),
            }),
        }
    }

    fn cancel_persisted_warm_vm(&self, handle: &VmHandle) -> Result<(), VmError> {
        match self.send_rpc(&UnixVmHostRequest::ShutdownVm {
            vm_id: handle.vm_id.clone(),
            fstrim: false,
            grace_ms: 2_000,
            force: false,
            persisted_only: true,
            session_owner_token: None,
            expected_runtime_id: None,
        })? {
            UnixVmHostResponse::VmStopped { .. } => Ok(()),
            UnixVmHostResponse::Error { message } => {
                if message.to_ascii_lowercase().contains("is busy") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: self.backend_name,
                        message,
                    })
                }
            }
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected persisted unix vmhost ShutdownVm response: {other:?}"),
            }),
        }
    }

    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
        match self.send_rpc(&UnixVmHostRequest::ShutdownVm {
            vm_id: handle.vm_id.clone(),
            fstrim: false,
            grace_ms: 0,
            force: true,
            persisted_only: false,
            session_owner_token: None,
            expected_runtime_id: (!handle.runtime_id.is_empty()).then(|| handle.runtime_id.clone()),
        })? {
            UnixVmHostResponse::VmStopped { .. } => Ok(()),
            UnixVmHostResponse::Error { message } => {
                let lower = message.to_ascii_lowercase();
                if lower.contains("is busy") || lower.contains("runtime_id mismatch") {
                    Err(VmError::LockConflict(message))
                } else {
                    Err(VmError::Backend {
                        backend: self.backend_name,
                        message,
                    })
                }
            }
            other => Err(VmError::Backend {
                backend: self.backend_name,
                message: format!("unexpected unix vmhost ShutdownVm(force) response: {other:?}"),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// macOS LaunchAgent & Native Linux systemd --user service generation & control
// ---------------------------------------------------------------------------

fn validate_posix_service_path(path: &Path, field: &str) -> Result<String, VmError> {
    let raw = path.to_string_lossy();
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.bytes().any(|b| b == 0 || b < 0x20)
        || raw.contains('\n')
        || raw.contains('\r')
    {
        return Err(VmError::InvalidConfig(format!(
            "{field} must be a clean absolute POSIX path: '{raw}'"
        )));
    }
    Ok(raw.into_owned())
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

fn systemd_escape_specifiers(input: &str) -> String {
    input.replace('%', "%%")
}

fn systemd_quote_arg(arg: &str) -> String {
    let escaped = systemd_escape_specifiers(arg)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "$$");
    format!("\"{escaped}\"")
}

/// Generates a macOS `LaunchAgent` plist (`com.berth.vmhost`) keeping
/// `berth vm service run` running at login and restarting automatically on crash.
pub fn build_macos_launchagent_plist(
    berth_bin: &Path,
    state_dir: &Path,
    log_path: &Path,
) -> Result<String, VmError> {
    let bin = validate_posix_service_path(berth_bin, "berth_bin")?;
    let state = validate_posix_service_path(state_dir, "state_dir")?;
    let log = validate_posix_service_path(log_path, "log_path")?;

    let mut path_parts = Vec::new();
    if let Some(dir) = berth_bin.parent().and_then(|p| p.to_str())
        && !dir.is_empty()
    {
        path_parts.push(dir.to_string());
    }
    for base in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ] {
        if !path_parts.iter().any(|p| p == base) {
            path_parts.push(base.to_string());
        }
    }
    let env_path = path_parts.join(":");

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{label}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{bin}</string>\n\
    <string>vm</string>\n\
    <string>service</string>\n\
    <string>run</string>\n\
    <string>--state-dir</string>\n\
    <string>{state}</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>ThrottleInterval</key>\n\
  <integer>3</integer>\n\
  <key>StandardOutPath</key>\n\
  <string>{log}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log}</string>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>PATH</key>\n\
    <string>{env_path}</string>\n\
  </dict>\n\
</dict>\n\
</plist>\n",
        label = MACOS_LAUNCHAGENT_LABEL,
        bin = xml_escape(&bin),
        state = xml_escape(&state),
        log = xml_escape(&log),
        env_path = xml_escape(&env_path),
    ))
}

/// Generates a native Linux `systemd --user` unit (`berth-vmhost.service`)
/// keeping `berth vm service run` active across reboots and crashes.
pub fn build_linux_systemd_user_unit(
    berth_bin: &Path,
    state_dir: &Path,
    log_path: &Path,
) -> Result<String, VmError> {
    let bin = validate_posix_service_path(berth_bin, "berth_bin")?;
    let state = validate_posix_service_path(state_dir, "state_dir")?;
    let log = validate_posix_service_path(log_path, "log_path")?;

    let mut path_parts = Vec::new();
    if let Some(dir) = berth_bin.parent().and_then(|p| p.to_str())
        && !dir.is_empty()
    {
        path_parts.push(systemd_escape_specifiers(dir));
    }
    for base in ["%h/.local/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
        if !path_parts.iter().any(|p| p == base) {
            path_parts.push(base.to_string());
        }
    }
    let env_path = path_parts.join(":");
    let env_quoted = format!(
        "\"PATH={}\"",
        env_path.replace('\\', "\\\\").replace('"', "\\\"")
    );

    Ok(format!(
        "[Unit]\n\
Description=Berth Micro-VM persistent warm host daemon\n\
After=default.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={bin} vm service run --state-dir {state}\n\
Restart=always\n\
RestartSec=3\n\
StandardOutput=append:{log}\n\
StandardError=append:{log}\n\
Environment={env_path_quoted}\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        bin = systemd_quote_arg(&bin),
        state = systemd_quote_arg(&state),
        log = systemd_escape_specifiers(&log),
        env_path_quoted = env_quoted,
    ))
}

/// Live status of the macOS LaunchAgent or Linux `systemd --user` warm-VM host service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixVmHostServiceStatus {
    pub platform: String,
    pub service_manager: String,
    pub service_name: String,
    pub unit_path: String,
    pub installed: bool,
    pub service_state: String,
    pub socket_path: String,
    pub vmhost_reachable: bool,
    pub warm_vm: bool,
    #[serde(default)]
    pub multi_session: bool,
    #[serde(default)]
    pub vm_list_ok: bool,
    pub running_warm_vms: usize,
    pub active_sessions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Install report returned by [`install_unix_vmhost_service`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixVmHostServiceInstallReport {
    pub platform: String,
    pub service_manager: String,
    pub service_name: String,
    pub unit_path: String,
    pub socket_path: String,
    pub warm_registry: String,
    pub log_file: String,
    pub unit_written: bool,
    pub installed: bool,
    pub enabled: bool,
    pub started: bool,
    pub already_running: bool,
    pub vmhost_reachable: bool,
    pub warm_vm: bool,
    #[serde(default)]
    pub multi_session: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[cfg(target_os = "macos")]
fn macos_launchagent_plist_path() -> Result<PathBuf, VmError> {
    let home = dirs::home_dir()
        .ok_or_else(|| VmError::InvalidConfig("unable to resolve $HOME on macOS".into()))?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_LAUNCHAGENT_LABEL}.plist")))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_systemd_unit_path() -> Result<PathBuf, VmError> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
        .ok_or_else(|| VmError::InvalidConfig("unable to resolve ~/.config on Linux".into()))?;
    Ok(base
        .join("systemd")
        .join("user")
        .join(LINUX_SYSTEMD_UNIT_NAME))
}

/// Decodes XML entities in a single left-to-right pass so `&amp;lt;` decodes
/// to `&lt;` instead of being double-decoded into `<`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn decode_xml_entities_single_pass(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(tail) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = tail;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Faithfully tokenizes a systemd `ExecStart=` value (respecting double/single
/// quotes, backslash escapes `\"` / `\\`, and `%%` / `$$` unescaping) and
/// extracts the argument following `--state-dir`.
#[cfg(any(unix, test))]
pub(crate) fn parse_systemd_exec_start_state_dir(raw: &str) -> Option<PathBuf> {
    fn unescape_systemd_specifiers(token: &str) -> String {
        let mut out = String::with_capacity(token.len());
        let mut chars = token.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' && chars.peek() == Some(&'%') {
                chars.next();
                out.push('%');
            } else if c == '$' && chars.peek() == Some(&'$') {
                chars.next();
                out.push('$');
            } else {
                out.push(c);
            }
        }
        out
    }

    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(after) = trimmed.strip_prefix("ExecStart=") else {
            continue;
        };
        let mut args: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut in_token = false;
        let mut quote: Option<char> = None;
        let mut chars = after.chars();
        while let Some(ch) = chars.next() {
            match quote {
                Some('"') => match ch {
                    '"' => quote = None,
                    '\\' => {
                        let next = chars.next()?;
                        cur.push(next);
                    }
                    other => cur.push(other),
                },
                Some('\'') => match ch {
                    '\'' => quote = None,
                    other => cur.push(other),
                },
                None => match ch {
                    '"' | '\'' => {
                        quote = Some(ch);
                        in_token = true;
                    }
                    '\\' => {
                        let next = chars.next()?;
                        cur.push(next);
                        in_token = true;
                    }
                    c if c.is_ascii_whitespace() => {
                        if in_token {
                            args.push(unescape_systemd_specifiers(&cur));
                            cur.clear();
                            in_token = false;
                        }
                    }
                    other => {
                        cur.push(other);
                        in_token = true;
                    }
                },
                Some(_) => unreachable!(),
            }
        }
        if quote.is_some() {
            return None;
        }
        if in_token {
            args.push(unescape_systemd_specifiers(&cur));
        }
        for pair in args.windows(2) {
            if pair[0] == "--state-dir" && !pair[1].is_empty() {
                return Some(PathBuf::from(&pair[1]));
            }
        }
    }
    None
}

/// Parses an existing macOS LaunchAgent plist or Linux systemd unit file to
/// discover the `--state-dir` currently configured for the global per-user
/// service. Fails closed with `Err` if the unit file exists on disk but cannot
/// be read or parsed faithfully.
#[cfg(unix)]
fn extract_existing_service_state_dir(unit_path: &Path) -> Result<Option<PathBuf>, VmError> {
    if !unit_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(unit_path).map_err(|e| {
        VmError::LockConflict(format!(
            "refusing service change: failed reading existing service unit '{}' to check active daemon ({e}); pass --force to override",
            unit_path.display()
        ))
    })?;
    #[cfg(target_os = "macos")]
    let parsed = (|| -> Option<PathBuf> {
        let marker = "<string>--state-dir</string>";
        let idx = raw.find(marker)?;
        let rest = &raw[idx + marker.len()..];
        let start = rest.find("<string>")? + "<string>".len();
        let after = &rest[start..];
        let end = after.find("</string>")?;
        let val = decode_xml_entities_single_pass(&after[..end]);
        (!val.is_empty()).then(|| PathBuf::from(val))
    })();
    #[cfg(not(target_os = "macos"))]
    let parsed = parse_systemd_exec_start_state_dir(&raw);

    parsed.map(Some).ok_or_else(|| {
        VmError::LockConflict(format!(
            "refusing service change: existing service unit '{}' could not be parsed for `--state-dir` to verify active daemon state; pass --force to override",
            unit_path.display()
        ))
    })
}

/// Scans `<state_dir>/cages/*/vm/home.img.unpreserved-projection.json` for any
/// unresolved projection markers on disk.
#[cfg(unix)]
fn find_unpreserved_projection_markers_under(state_dir: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let cages_dir = state_dir.join("cages");
    let Ok(entries) = fs::read_dir(&cages_dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let home_img = entry.path().join("vm").join("home.img");
        if let Some(reason) = read_unpreserved_projection_marker(&home_img) {
            found.push((entry.file_name().to_string_lossy().into_owned(), reason));
        }
    }
    found
}

/// Checks whether a Unix daemon for `dir` is safe to stop/uninstall.
///
/// Refuses if:
/// - Active sessions are connected (`active_connections > 0`),
/// - Any VM has an unresolved projection marker on disk or reported by daemon,
/// - Daemon holds `vmhost.lock` without answering `Ping` or `ListVms` fails, or
/// - `require_zero_running_vms == true` and any VM is still `Running`/`Prewarming`
///   (stopping the Unix daemon terminates its child hypervisors without guest
///   `__shutdown_ready__` confirmation; operators must run `berth vm stop --all`
///   first or pass `--force`).
#[cfg(unix)]
fn ensure_unix_daemon_safe_to_stop(
    dir: &Path,
    require_zero_running_vms: bool,
) -> Result<(), VmError> {
    let markers = find_unpreserved_projection_markers_under(dir);
    if !markers.is_empty() {
        let summary: Vec<String> = markers
            .iter()
            .map(|(acct, reason)| format!("{acct} ({reason})"))
            .collect();
        return Err(VmError::SessionSync(format!(
            "refusing service change for '{}' due to unresolved projection marker(s): {}; recover session data or pass --force",
            dir.display(),
            summary.join("; ")
        )));
    }
    let sock_path = resolve_unix_vmhost_socket_path(dir);
    let lock_path = resolve_unix_vmhost_lock_path(dir);
    let lock_held = is_lock_file_held(&lock_path);
    match probe_unix_vmhost_socket(&sock_path) {
        Some(ping) => {
            let client = UnixVmHostBackend::new(
                if ping.backend_name == "apple-vz" {
                    "apple-vz"
                } else {
                    "firecracker"
                },
                sock_path,
            );
            let vms = client.list_warm_vms().map_err(|err| {
                VmError::LockConflict(format!(
                    "refusing service change for '{}' because active session check failed ({err}); pass --force to override",
                    dir.display()
                ))
            })?;
            let marked: Vec<&str> = vms
                .iter()
                .filter(|v| v.has_unpreserved_projection)
                .map(|v| v.vm_id.as_str())
                .collect();
            if !marked.is_empty() {
                return Err(VmError::SessionSync(format!(
                    "refusing service change for '{}': warm VM(s) [{}] have unresolved projection markers; recover session data or pass --force",
                    dir.display(),
                    marked.join(", ")
                )));
            }
            let active: usize = vms.iter().map(|v| v.active_connections).sum();
            if active > 0 {
                return Err(VmError::LockConflict(format!(
                    "refusing service change while {active} active Micro-VM session(s) exist in '{}'; close sessions or pass --force",
                    dir.display()
                )));
            }
            if require_zero_running_vms {
                let running: Vec<&str> = vms
                    .iter()
                    .filter(|v| {
                        v.state.eq_ignore_ascii_case("Running")
                            || v.state.eq_ignore_ascii_case("Prewarming")
                    })
                    .map(|v| v.vm_id.as_str())
                    .collect();
                if !running.is_empty() {
                    return Err(VmError::LockConflict(format!(
                        "refusing non-forced service stop while warm VM(s) [{}] are running in '{}'; run `berth vm stop --all` first for guest-confirmed shutdown/fstrim, or pass --force",
                        running.join(", "),
                        dir.display()
                    )));
                }
                // Atomically quiesce new admissions inside the daemon BEFORE
                // returning; on transport error/timeout, best-effort resume so
                // a lost acknowledgement cannot strand admissions disabled.
                if let Err(err) = client.quiesce(true) {
                    if !matches!(err, VmError::LockConflict(_)) {
                        let _ = client.quiesce(false);
                    }
                    return Err(err);
                }
            }
            Ok(())
        }
        None if lock_held => Err(VmError::LockConflict(format!(
            "refusing service change: daemon holds {} but did not answer Ping (cannot confirm zero active sessions/running VMs); pass --force to override",
            lock_path.display()
        ))),
        None => Ok(()),
    }
}

/// Installs & optionally starts the persistent warm-VM host service on macOS
/// (`LaunchAgent`) or Native Linux (`systemd --user`). Never kills an already-running
/// daemon instance.
pub fn install_unix_vmhost_service(
    berth_bin: &Path,
    state_dir: &Path,
    start_if_stopped: bool,
) -> Result<UnixVmHostServiceInstallReport, VmError> {
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};

        let plist_path = macos_launchagent_plist_path()?;
        if let Some(existing_dir) = extract_existing_service_state_dir(&plist_path)?
            && existing_dir != state_dir
        {
            let ex_sock = resolve_unix_vmhost_socket_path(&existing_dir);
            let ex_lock = resolve_unix_vmhost_lock_path(&existing_dir);
            if probe_unix_vmhost_socket(&ex_sock).is_some() || is_lock_file_held(&ex_lock) {
                return Err(VmError::LockConflict(format!(
                    "existing LaunchAgent {MACOS_LAUNCHAGENT_LABEL} is actively serving '{}'; stop/uninstall it before switching --state-dir to '{}'",
                    existing_dir.display(),
                    state_dir.display()
                )));
            }
            // Read-only marker check without quiescing an unrelated daemon.
            let markers = find_unpreserved_projection_markers_under(&existing_dir);
            if !markers.is_empty() {
                return Err(VmError::SessionSync(format!(
                    "refusing to switch --state-dir away from '{}': unresolved projection marker(s) remain",
                    existing_dir.display()
                )));
            }
        }
        let sock_path = resolve_unix_vmhost_socket_path(state_dir);
        let lock_path = resolve_unix_vmhost_lock_path(state_dir);
        let warm_reg = resolve_unix_vmhost_warm_registry_path(state_dir);
        let log_path = resolve_unix_vmhost_log_path(state_dir);
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let plist = build_macos_launchagent_plist(berth_bin, state_dir, &log_path)?;
        fs::write(&plist_path, plist)?;

        let initial_probe = probe_unix_vmhost_socket(&sock_path);
        let lock_held = is_lock_file_held(&lock_path);
        let already_running = initial_probe.is_some() || lock_held;
        let mut enabled = already_running;
        let mut started = false;
        let mut warning = if lock_held && initial_probe.is_none() {
            Some(
                "existing berth-vmhost daemon holds vmhost.lock; updated plist without interrupting live VMs"
                    .to_string(),
            )
        } else {
            None
        };
        let mut final_probe = initial_probe;

        if !already_running && start_if_stopped {
            let uid = rustix::process::getuid().as_raw();
            let domain = format!("gui/{uid}");
            let label_target = format!("{domain}/{MACOS_LAUNCHAGENT_LABEL}");

            // Only bootout a stale loaded-but-stopped job when confirmed NOT running.
            let _ = Command::new("launchctl")
                .args(["bootout", &label_target])
                .stdin(Stdio::null())
                .output();
            let boot_out = Command::new("launchctl")
                .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
                .stdin(Stdio::null())
                .output();
            let boot_ok = boot_out.as_ref().is_ok_and(|o| o.status.success());
            enabled = boot_ok;
            let _ = Command::new("launchctl")
                .args(["kickstart", &label_target])
                .stdin(Stdio::null())
                .output();
            started = boot_ok || probe_unix_vmhost_socket(&sock_path).is_some();

            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline {
                if let Some(p) = probe_unix_vmhost_socket(&sock_path) {
                    final_probe = Some(p);
                    enabled = true;
                    started = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            if final_probe.is_none() {
                let err_detail = boot_out
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        "launchctl bootstrap did not bring vmhost.sock online".into()
                    });
                warning = Some(format!(
                    "LaunchAgent plist written to {}, but daemon is not reachable yet ({err_detail}); check {}",
                    plist_path.display(),
                    log_path.display()
                ));
            }
        }

        Ok(UnixVmHostServiceInstallReport {
            platform: "macos".to_string(),
            service_manager: "launchd".to_string(),
            service_name: MACOS_LAUNCHAGENT_LABEL.to_string(),
            unit_path: plist_path.display().to_string(),
            socket_path: sock_path.display().to_string(),
            warm_registry: warm_reg.display().to_string(),
            log_file: log_path.display().to_string(),
            unit_written: true,
            installed: plist_path.is_file(),
            enabled,
            started,
            already_running,
            vmhost_reachable: final_probe.is_some(),
            warm_vm: final_probe.as_ref().is_some_and(|p| p.warm_vm),
            multi_session: final_probe.as_ref().is_some_and(|p| p.multi_session),
            warning,
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};

        let unit_path = linux_systemd_unit_path()?;
        if let Some(existing_dir) = extract_existing_service_state_dir(&unit_path)?
            && existing_dir != state_dir
        {
            let ex_sock = resolve_unix_vmhost_socket_path(&existing_dir);
            let ex_lock = resolve_unix_vmhost_lock_path(&existing_dir);
            if probe_unix_vmhost_socket(&ex_sock).is_some() || is_lock_file_held(&ex_lock) {
                return Err(VmError::LockConflict(format!(
                    "existing systemd unit {LINUX_SYSTEMD_UNIT_NAME} is actively serving '{}'; stop/uninstall it before switching --state-dir to '{}'",
                    existing_dir.display(),
                    state_dir.display()
                )));
            }
            let markers = find_unpreserved_projection_markers_under(&existing_dir);
            if !markers.is_empty() {
                return Err(VmError::SessionSync(format!(
                    "refusing to switch --state-dir away from '{}': unresolved projection marker(s) remain",
                    existing_dir.display()
                )));
            }
        }
        let sock_path = resolve_unix_vmhost_socket_path(state_dir);
        let lock_path = resolve_unix_vmhost_lock_path(state_dir);
        let warm_reg = resolve_unix_vmhost_warm_registry_path(state_dir);
        let log_path = resolve_unix_vmhost_log_path(state_dir);
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = unit_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let unit = build_linux_systemd_user_unit(berth_bin, state_dir, &log_path)?;
        fs::write(&unit_path, unit)?;

        let initial_probe = probe_unix_vmhost_socket(&sock_path);
        let lock_held = is_lock_file_held(&lock_path);
        let already_running = initial_probe.is_some() || lock_held;
        let mut enabled = false;
        let mut started = false;
        let mut warning = None;
        let mut final_probe = initial_probe;

        let reload_out = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .stdin(Stdio::null())
            .output();
        if let Ok(ref out) = reload_out
            && out.status.success()
        {
            if !already_running && start_if_stopped {
                let enable_out = Command::new("systemctl")
                    .args(["--user", "enable", "--now", LINUX_SYSTEMD_UNIT_NAME])
                    .stdin(Stdio::null())
                    .output();
                if enable_out.as_ref().is_ok_and(|o| o.status.success()) {
                    enabled = true;
                    started = true;
                    let deadline = Instant::now() + Duration::from_secs(6);
                    while Instant::now() < deadline {
                        if let Some(p) = probe_unix_vmhost_socket(&sock_path) {
                            final_probe = Some(p);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    if final_probe.is_none() {
                        warning = Some(format!(
                            "systemd unit enabled and started at {}, but daemon socket {} is not reachable yet; check {}",
                            unit_path.display(),
                            sock_path.display(),
                            log_path.display()
                        ));
                    }
                } else if let Ok(out) = enable_out {
                    warning = Some(format!(
                        "systemd unit written to {}, but `systemctl --user enable --now` failed: {}",
                        unit_path.display(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
            } else {
                let enable_out = Command::new("systemctl")
                    .args(["--user", "enable", LINUX_SYSTEMD_UNIT_NAME])
                    .stdin(Stdio::null())
                    .output();
                enabled = enable_out.as_ref().is_ok_and(|o| o.status.success());
            }
            // Only mutate account-wide linger when explicitly opted in via
            // `BERTH_ENABLE_LINGER=1`; otherwise leave host lingering policy untouched.
            let opt_in_linger = std::env::var("BERTH_ENABLE_LINGER")
                .ok()
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
            if opt_in_linger
                && enabled
                && start_if_stopped
                && let Ok(user) = std::env::var("USER")
                && !user.trim().is_empty()
            {
                let _ = Command::new("loginctl")
                    .args(["enable-linger", user.trim()])
                    .stdin(Stdio::null())
                    .output();
            }
        } else {
            let reason = reload_out
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "systemd user bus unavailable".into());
            warning = Some(format!(
                "systemd unit written to {}, but `systemctl --user` is unavailable ({reason})",
                unit_path.display()
            ));
        }

        Ok(UnixVmHostServiceInstallReport {
            platform: "linux".to_string(),
            service_manager: "systemd-user".to_string(),
            service_name: LINUX_SYSTEMD_UNIT_NAME.to_string(),
            unit_path: unit_path.display().to_string(),
            socket_path: sock_path.display().to_string(),
            warm_registry: warm_reg.display().to_string(),
            log_file: log_path.display().to_string(),
            unit_written: true,
            installed: enabled,
            enabled,
            started,
            already_running,
            vmhost_reachable: final_probe.is_some(),
            warm_vm: final_probe.as_ref().is_some_and(|p| p.warm_vm),
            multi_session: final_probe.as_ref().is_some_and(|p| p.multi_session),
            warning,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (berth_bin, state_dir, start_if_stopped);
        Err(VmError::HostUnsupported {
            backend: "unix-vmhost",
            reason: "Unix service install is only supported on macOS and Linux".into(),
        })
    }
}

/// RAII rollback guard that resumes admissions on every quiesced Unix daemon
/// whenever `uninstall_unix_vmhost_service` exits early via any `?` error path!
#[cfg(unix)]
struct UnixQuiesceRollbackGuard {
    dirs: Vec<PathBuf>,
    disarmed: bool,
}

#[cfg(unix)]
impl UnixQuiesceRollbackGuard {
    fn new() -> Self {
        Self {
            dirs: Vec::new(),
            disarmed: false,
        }
    }

    fn push(&mut self, dir: PathBuf) {
        self.dirs.push(dir);
    }

    /// Removes stopped daemons from rollback while keeping any surviving
    /// daemon (e.g. an independently launched daemon or a second `--state-dir`
    /// daemon) armed so Drop resumes its admissions independently!
    fn retain_only_surviving(&mut self) {
        self.dirs.retain(|d| {
            let s = resolve_unix_vmhost_socket_path(d);
            probe_unix_vmhost_socket(&s).is_some()
        });
        if self.dirs.is_empty() {
            self.disarmed = true;
        }
    }
}

#[cfg(unix)]
impl Drop for UnixQuiesceRollbackGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        for d in &self.dirs {
            let s = resolve_unix_vmhost_socket_path(d);
            if let Some(p) = probe_unix_vmhost_socket(&s) {
                let c = UnixVmHostBackend::new(
                    if p.backend_name == "apple-vz" {
                        "apple-vz"
                    } else {
                        "firecracker"
                    },
                    s,
                );
                let _ = c.quiesce(false);
            }
        }
    }
}

/// Uninstalls the macOS LaunchAgent or Linux `systemd --user` service.
/// Refuses if active sessions are connected or daemon state is inconclusive
/// unless `force == true`.
pub fn uninstall_unix_vmhost_service(state_dir: &Path, force: bool) -> Result<(), VmError> {
    #[cfg(unix)]
    let mut quiesce_guard = UnixQuiesceRollbackGuard::new();
    #[cfg(unix)]
    if !force {
        // Resolve & parse the existing unit path BEFORE quiescing anything so
        // parse/discovery errors never leave a daemon quiesced!
        #[cfg(target_os = "macos")]
        let unit_path = macos_launchagent_plist_path()?;
        #[cfg(not(target_os = "macos"))]
        let unit_path = linux_systemd_unit_path()?;
        let existing_dir_opt = extract_existing_service_state_dir(&unit_path)?;

        ensure_unix_daemon_safe_to_stop(state_dir, true)?;
        quiesce_guard.push(state_dir.to_path_buf());
        if let Some(existing_dir) = existing_dir_opt
            && existing_dir != state_dir
        {
            ensure_unix_daemon_safe_to_stop(&existing_dir, true)?;
            quiesce_guard.push(existing_dir);
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};

        let plist_path = macos_launchagent_plist_path()?;
        let uid = rustix::process::getuid().as_raw();
        let target = format!("gui/{uid}/{MACOS_LAUNCHAGENT_LABEL}");
        let bootout = Command::new("launchctl")
            .args(["bootout", &target])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| VmError::Backend {
                backend: "apple-vz",
                message: format!("failed invoking launchctl bootout: {e}"),
            })?;
        if !bootout.status.success() {
            let stderr = String::from_utf8_lossy(&bootout.stderr);
            let low = stderr.to_ascii_lowercase();
            // Exit 3 / "could not find service" means it was already unloaded.
            if !low.contains("could not find service") && !low.contains("no such process") {
                return Err(VmError::Backend {
                    backend: "apple-vz",
                    message: format!("launchctl bootout failed: {}", stderr.trim()),
                });
            }
        }
        if plist_path.exists() {
            fs::remove_file(&plist_path)?;
        }
        quiesce_guard.retain_only_surviving();
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};

        let unit_path = linux_systemd_unit_path()?;
        let disable_out = Command::new("systemctl")
            .args(["--user", "disable", "--now", LINUX_SYSTEMD_UNIT_NAME])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| VmError::Backend {
                backend: "firecracker",
                message: format!("failed invoking systemctl --user disable --now: {e}"),
            })?;
        if !disable_out.status.success() {
            let stderr = String::from_utf8_lossy(&disable_out.stderr);
            let low = stderr.to_ascii_lowercase();
            let benign = low.contains("does not exist") || low.contains("not loaded");
            if !benign && unit_path.exists() {
                return Err(VmError::Backend {
                    backend: "firecracker",
                    message: format!("systemctl --user disable --now failed: {}", stderr.trim()),
                });
            }
        }
        if unit_path.exists() {
            fs::remove_file(&unit_path)?;
        }
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .stdin(Stdio::null())
            .output();
        quiesce_guard.retain_only_surviving();
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (state_dir, force);
        Err(VmError::HostUnsupported {
            backend: "unix-vmhost",
            reason: "Unix service uninstall is only supported on macOS and Linux".into(),
        })
    }
}

/// Queries the macOS LaunchAgent / Linux `systemd --user` service plus live
/// `vmhost.sock` reachability and warm VM counts (strictly read-only).
pub fn query_unix_vmhost_service_status(state_dir: &Path) -> UnixVmHostServiceStatus {
    let sock_path = resolve_unix_vmhost_socket_path(state_dir);
    #[cfg(unix)]
    let ping = probe_unix_vmhost_socket(&sock_path);
    #[cfg(unix)]
    let (vm_list_ok, running_warm_vms, active_sessions, vm_list_err) = if let Some(ref p) = ping {
        let client = UnixVmHostBackend::new(
            if p.backend_name == "apple-vz" {
                "apple-vz"
            } else {
                "firecracker"
            },
            sock_path.clone(),
        );
        match client.list_warm_vms() {
            Ok(vms) => {
                let running = vms
                    .iter()
                    .filter(|v| v.state.eq_ignore_ascii_case("Running"))
                    .count();
                let active = vms.iter().map(|v| v.active_connections).sum();
                (true, running, active, None)
            }
            Err(err) => (
                false,
                0,
                0,
                Some(format!("failed enumerating warm VMs: {err}")),
            ),
        }
    } else {
        (false, 0, 0, None)
    };

    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};

        let plist_path = macos_launchagent_plist_path().unwrap_or_default();
        let installed = plist_path.is_file();
        let uid = rustix::process::getuid().as_raw();
        let target = format!("gui/{uid}/{MACOS_LAUNCHAGENT_LABEL}");
        let loaded = Command::new("launchctl")
            .args(["print", &target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let service_state = if ping.is_some() {
            "Running".to_string()
        } else if loaded {
            "Loaded".to_string()
        } else if installed {
            "Stopped".to_string()
        } else {
            "NotInstalled".to_string()
        };
        UnixVmHostServiceStatus {
            platform: "macos".to_string(),
            service_manager: "launchd".to_string(),
            service_name: MACOS_LAUNCHAGENT_LABEL.to_string(),
            unit_path: plist_path.display().to_string(),
            installed,
            service_state,
            socket_path: sock_path.display().to_string(),
            vmhost_reachable: ping.is_some(),
            warm_vm: ping.as_ref().is_some_and(|p| p.warm_vm),
            multi_session: ping.as_ref().is_some_and(|p| p.multi_session),
            vm_list_ok,
            running_warm_vms,
            active_sessions,
            pid: ping.map(|p| p.pid),
            detail: vm_list_err,
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};

        let unit_path = linux_systemd_unit_path().unwrap_or_default();
        let installed = unit_path.is_file();
        let mut service_state = if installed {
            "Stopped".to_string()
        } else {
            "NotInstalled".to_string()
        };
        let mut detail = vm_list_err;
        if let Ok(out) = Command::new("systemctl")
            .args(["--user", "is-active", LINUX_SYSTEMD_UNIT_NAME])
            .stdin(Stdio::null())
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                service_state = text;
            }
        } else if detail.is_none() {
            detail = Some("systemctl --user unavailable".into());
        }
        if ping.is_some() && service_state != "active" {
            service_state = "Running".to_string();
        }
        UnixVmHostServiceStatus {
            platform: "linux".to_string(),
            service_manager: "systemd-user".to_string(),
            service_name: LINUX_SYSTEMD_UNIT_NAME.to_string(),
            unit_path: unit_path.display().to_string(),
            installed,
            service_state,
            socket_path: sock_path.display().to_string(),
            vmhost_reachable: ping.is_some(),
            warm_vm: ping.as_ref().is_some_and(|p| p.warm_vm),
            multi_session: ping.as_ref().is_some_and(|p| p.multi_session),
            vm_list_ok,
            running_warm_vms,
            active_sessions,
            pid: ping.map(|p| p.pid),
            detail,
        }
    }
    #[cfg(not(unix))]
    {
        UnixVmHostServiceStatus {
            platform: std::env::consts::OS.to_string(),
            service_manager: "none".to_string(),
            service_name: String::new(),
            unit_path: String::new(),
            installed: false,
            service_state: "Unsupported".to_string(),
            socket_path: sock_path.display().to_string(),
            vmhost_reachable: false,
            warm_vm: false,
            multi_session: false,
            vm_list_ok: false,
            running_warm_vms: 0,
            active_sessions: 0,
            pid: None,
            detail: Some("Unix warm-VM service is only supported on macOS and Linux".into()),
        }
    }
}
