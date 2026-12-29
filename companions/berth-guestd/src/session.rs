//! Per-session `mntns + netns` isolation supervisor (Landmine #1 defense).
//!
//! Each `StartSession` allocates an isolated [`SessionContext`] with:
//! - Private staging directories bound via `CLONE_NEWNS` to neutral guest paths:
//!   - `/run/sys-state` (root-owned `0755`, read-only `0444` files — zero sibling visibility)
//!   - `/tmp/inbox` (`0400` read-only attachments)
//!   - `/workspace` and `/mnt/workstation/<alias>`
//! - Private network namespace (`CLONE_NEWNET`) with its own `tun0` device wired
//!   exclusively to THIS session's [`ChannelKind::NetFrame`] stream — making
//!   cross-session `10.200.0.10:22` misrouting structurally impossible.
//! - POSIX PTY allocation, `TIOCSWINSZ` + `SIGWINCH` resize, signal/cancel
//!   forwarding, and clean `SessionExited` reporting.
//! - Atomic, fail-closed `WorkflowAssetSync` read-only generation projection
//!   rejecting symlink escapes and forbidden credential filenames.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use berth_protocol::{BarrierPhase, ChannelKind, MuxStream, StreamMux, SyncedAssetFile};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::fuse_watchdog::{FuseWatchdog, FuseWatchdogError, RevokeOutcome, discover_fuse_conn_id};
use crate::init::{
    GUEST_HOME_DIR, GUEST_INBOX_DIR, GUEST_SYS_STATE_DIR, GUEST_TOOLS_DIR,
    GUEST_WORKFLOW_ASSETS_DIR, GUEST_WORKSPACE_DIR, GUEST_WORKSTATION_MNT_DIR, GuestOsOps,
    InitError, ManagedPidRegistry, MountFlags, MountSpec, PROC_MOUNTINFO_PATH,
    contains_forbidden_guest_brand, global_pid_registry,
};
use crate::session_sync::{PhantomSeedBaseline, sha256_hex};
use crate::status::{
    StatusError, StatusRegistry, publish_workstation_metadata, publish_workstation_prompt,
};

#[cfg(unix)]
pub use pty_unix::{run_exec_trampoline, run_session_trampoline_from_env};

/// Private root-only environment variable names used to hand the start-gate and
/// launch-spec descriptors to the synchronous session trampoline without placing
/// any trampoline flags in `/proc/1/cmdline`.
pub const INIT_GATE_FD_ENV: &str = "_INIT_GATE_FD";
pub const INIT_SPEC_FD_ENV: &str = "_INIT_SPEC_FD";

/// Default session-local IPv4 CIDR assigned to each isolated `netns`'s L2 `eth0` interface.
pub const SESSION_TUN_IFNAME: &str = "eth0";
pub const SESSION_TUN_IPV4_CIDR: &str = "10.200.0.2/24";
pub const SESSION_TUN_GATEWAY_IPV4: &str = "10.200.0.1";
pub const SESSION_TUN_MTU: u32 = 1500;
pub const SESSION_GUEST_MAC: &str = "52:54:00:12:34:56";
pub const SESSION_GUEST_MAC_BYTES: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
pub const SESSION_GATEWAY_MAC: &str = "52:54:00:00:00:01";
pub const SESSION_GATEWAY_MAC_BYTES: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];

/// Default host-side SFTP VIP reachable inside each session's isolated `netns`.
pub const SESSION_SSHFS_HOST: &str = "10.200.0.10";
pub const SESSION_SSHFS_PORT: u16 = 22;
pub const DEFAULT_SSHFS_BIN: &str = "/usr/bin/sshfs";
pub const DEFAULT_SSHFS_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Neutral filenames written into `/run/sys-state/` for `ssh workstation`.
pub const WORKSTATION_ID_FILENAME: &str = "workstation_id";
pub const WORKSTATION_KNOWN_HOSTS_FILENAME: &str = "workstation_known_hosts";

/// Neutral relative directory and filename for the persisted workflow asset
/// ownership manifest under `<home_dir>`.
const SYNC_MANIFEST_REL_DIR: &str = ".local/state";
const SYNC_MANIFEST_FILENAME: &str = ".sync-manifest.json";

static CREDENTIAL_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Initial JSON header sent as the first frame on `ChannelKind::Pty` and
/// `ChannelKind::NetFrame` streams to bind the stream to an exact `session_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamBind {
    pub session_id: String,
}

impl StreamBind {
    pub fn encode_bytes(&self) -> Result<Bytes, SessionError> {
        let raw =
            serde_json::to_vec(self).map_err(|e| SessionError::InvalidStreamBind(e.to_string()))?;
        Ok(Bytes::from(raw))
    }

    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, SessionError> {
        if bytes.len() > 4096 {
            return Err(SessionError::InvalidStreamBind(
                "stream bind header exceeds 4 KiB".to_string(),
            ));
        }
        let bind: Self = serde_json::from_slice(bytes)
            .map_err(|e| SessionError::InvalidStreamBind(e.to_string()))?;
        validate_session_id(&bind.session_id)?;
        Ok(bind)
    }
}

/// Controls whether sessions enter real Linux kernel namespaces (`CLONE_NEWNS | CLONE_NEWNET`)
/// or simulate namespace isolation against per-session staging directories (for unprivileged tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceMode {
    /// Real Linux Micro-VM mode: enters `CLONE_NEWNS | CLONE_NEWNET`, applies
    /// private bind mounts, creates `tun0`, and drops to `dev_uid:dev_gid`.
    LinuxKernel,
    /// Unprivileged test/simulation mode: records namespace & mount operations
    /// via [`GuestOsOps`] while isolating files into per-session staging trees.
    Simulated,
}

/// Errors produced by session isolation, PTY, inbox, mount, or workflow asset ops.
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("invalid session_id '{0}'")]
    InvalidSessionId(String),

    #[error("session already exists: {0}")]
    DuplicateSession(String),

    #[error("unknown session: {0}")]
    UnknownSession(String),

    #[error("invalid session argv: {0}")]
    InvalidArgv(String),

    #[error("invalid guest path '{path}': {reason}")]
    InvalidGuestPath { path: String, reason: String },

    #[error("invalid inbox attachment '{filename}': {reason}")]
    InvalidInboxAttachment { filename: String, reason: String },

    #[error("workflow asset rejected ({rel_path}): {reason}")]
    WorkflowAssetRejected { rel_path: String, reason: String },

    #[error("stale workflow asset generation: received {received}, current {current}")]
    StaleWorkflowGeneration { received: u64, current: u64 },

    #[error("invalid stream bind header: {0}")]
    InvalidStreamBind(String),

    #[error("PTY error: {0}")]
    Pty(String),

    #[error("process spawn error: {0}")]
    Spawn(String),

    #[error("mount runner error: {0}")]
    MountRunner(String),

    #[error("workstation barrier failed for session '{session_id}': {reason}")]
    BarrierFailed { session_id: String, reason: String },

    #[error("session network readiness failed: {0}")]
    NetSetup(String),

    #[error("regional configuration error: {0}")]
    RegionalConfig(String),

    #[error("OS error: {0}")]
    Os(#[from] InitError),

    #[error("status publisher error: {0}")]
    Status(#[from] StatusError),

    #[error("FUSE watchdog error: {0}")]
    Fuse(#[from] FuseWatchdogError),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Per-session isolated staging directories backing the session's mount namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPaths {
    pub root: PathBuf,
    pub sys_state_dir: PathBuf,
    pub inbox_dir: PathBuf,
    pub workspace_dir: PathBuf,
    pub workstation_dir: PathBuf,
    pub workflow_dir: PathBuf,
    /// Per-session ephemeral `tmpfs` backing directory for host-authoritative
    /// session projection (`session-projection-v1`), bind-mounted onto
    /// `/home/dev/<session_phantom_mount_relpath>` inside `CLONE_NEWNS`.
    pub session_phantom_dir: Option<PathBuf>,
    /// Allowlisted `/home/dev`-relative target mount path (e.g. `.claude/projects`).
    pub session_phantom_mount_relpath: Option<String>,
}

/// Inputs for starting an isolated session (mirrors `ControlMessage::StartSession`).
#[derive(Debug, Clone)]
pub struct StartSessionSpec {
    pub session_id: String,
    pub agent: String,
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub guest_cwd: String,
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    pub workstation_enabled: bool,
    pub read_only_workspace: bool,
    pub prompt_file_path: Option<String>,
    pub prompt_content: Option<String>,
    pub gateway_loopback_port: u16,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub strict_region: bool,
    pub workstation_host_os: Option<String>,
    pub workstation_host_arch: Option<String>,
    pub workstation_shell: Option<String>,
    pub workstation_mode: Option<String>,
    pub ephemeral_session_mount_relpath: Option<String>,
}

/// Effective guest regional settings applied to the session's rootfs and environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppliedRegionalConfig {
    pub timezone: Option<String>,
    pub locale: Option<String>,
}

/// Notification emitted when a session's child process exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExitEvent {
    pub session_id: String,
    pub exit_code: i32,
    pub signal: Option<i32>,
    /// Bounded diagnostic stderr captured from non-interactive exec pipes
    /// (kept strictly separate from stdout so `-o` is never polluted!).
    pub stderr: Option<String>,
    /// Populated when BOTH host projection write-back AND durable guest
    /// `/home/dev` recovery failed, meaning volatile `tmpfs` still holds
    /// unpreserved user data and VM shutdown MUST be refused until recovered.
    pub recovery_failed_reason: Option<String>,
}

/// Active mount metadata published inside a session's neutral `workstation.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMountMeta {
    pub mount_id: String,
    pub mount_point: String,
    pub export_name: String,
    pub read_only: bool,
}

/// Parameters for granting a session FUSE/SSHFS mount.
#[derive(Clone)]
pub struct MountGrantSpec {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: String,
    pub export_name: String,
    pub read_only: bool,
    pub ssh_user: String,
    pub ssh_private_key_openssh: String,
    pub ssh_host_pubkey_openssh: String,
    pub explicit_conn_id: Option<u64>,
}

impl fmt::Debug for MountGrantSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountGrantSpec")
            .field("session_id", &self.session_id)
            .field("mount_id", &self.mount_id)
            .field("mount_point", &self.mount_point)
            .field("export_name", &self.export_name)
            .field("read_only", &self.read_only)
            .field("ssh_user", &self.ssh_user)
            .field("ssh_private_key_openssh", &"[REDACTED]")
            .field("ssh_host_pubkey_openssh", &self.ssh_host_pubkey_openssh)
            .field("explicit_conn_id", &self.explicit_conn_id)
            .finish()
    }
}

/// Request passed to [`MountRunner::mount_sshfs`].
#[derive(Clone, PartialEq, Eq)]
pub struct SshfsMountRequest {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub staged_mount_point: PathBuf,
    pub session_root: PathBuf,
    pub namespace_pid: u32,
    pub export_name: String,
    pub read_only: bool,
    pub ssh_user: String,
    pub ssh_private_key_openssh: String,
    pub ssh_host_pubkey_openssh: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub dev_uid: u32,
    pub dev_gid: u32,
}

impl fmt::Debug for SshfsMountRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshfsMountRequest")
            .field("session_id", &self.session_id)
            .field("mount_id", &self.mount_id)
            .field("mount_point", &self.mount_point)
            .field("staged_mount_point", &self.staged_mount_point)
            .field("session_root", &self.session_root)
            .field("namespace_pid", &self.namespace_pid)
            .field("export_name", &self.export_name)
            .field("read_only", &self.read_only)
            .field("ssh_user", &self.ssh_user)
            .field("ssh_private_key_openssh", &"[REDACTED]")
            .field("ssh_host_pubkey_openssh", &self.ssh_host_pubkey_openssh)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("dev_uid", &self.dev_uid)
            .field("dev_gid", &self.dev_gid)
            .finish()
    }
}

/// Handle representing a verified, active FUSE/SSHFS mount owned by a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountedSshfsHandle {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub export_name: String,
    pub read_only: bool,
    pub namespace_pid: u32,
    pub namespace_path: Option<PathBuf>,
    pub mountinfo_path: PathBuf,
    pub sshfs_pid: Option<u32>,
    pub conn_id: Option<u64>,
    pub key_dir: Option<PathBuf>,
}

/// Abstracts mounting, cache-coherence barrier draining/invalidation, and
/// unmounting of per-session FUSE/SSHFS mounts.
pub trait MountRunner: Send + Sync {
    fn mount_sshfs(&self, req: &SshfsMountRequest) -> Result<MountedSshfsHandle, SessionError>;

    fn drain_and_invalidate(
        &self,
        handle: &MountedSshfsHandle,
        phase: BarrierPhase,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
    ) -> Result<u64, SessionError>;

    fn unmount(&self, handle: &MountedSshfsHandle) -> Result<(), SessionError>;
}

/// Real Linux `/usr/bin/sshfs` mount runner.
///
/// Writes ephemeral client private key (`0600`) + host pubkey (`0600`) inside
/// session-private tmpfs, invokes `/usr/bin/sshfs` with `--host-pubkey`,
/// `--identity`, `--notify-ready-fd`, and read-only option when requested,
/// waits for readiness on `ready-fd`, verifies the mount appears in `mountinfo`
/// BEFORE succeeding, and wipes ephemeral key material on failure and exit.
pub struct LinuxSshfsMountRunner {
    sshfs_bin: PathBuf,
    mountinfo_override: Option<PathBuf>,
    enter_namespaces: bool,
    ready_timeout: Duration,
    os_ops: Arc<dyn GuestOsOps>,
    children: Mutex<BTreeMap<(String, String), std::process::Child>>,
    barrier_seqs: Mutex<BTreeMap<(String, String), u64>>,
}

impl LinuxSshfsMountRunner {
    #[must_use]
    pub fn new(os_ops: Arc<dyn GuestOsOps>) -> Self {
        Self {
            sshfs_bin: PathBuf::from(DEFAULT_SSHFS_BIN),
            mountinfo_override: None,
            enter_namespaces: true,
            ready_timeout: DEFAULT_SSHFS_READY_TIMEOUT,
            os_ops,
            children: Mutex::new(BTreeMap::new()),
            barrier_seqs: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates a configurable [`LinuxSshfsMountRunner`] (e.g. for unprivileged
    /// tests against a fake `sshfs` executable and temporary `mountinfo` file).
    #[must_use]
    pub fn with_options(
        sshfs_bin: PathBuf,
        mountinfo_override: Option<PathBuf>,
        enter_namespaces: bool,
        ready_timeout: Duration,
        os_ops: Arc<dyn GuestOsOps>,
    ) -> Self {
        Self {
            sshfs_bin,
            mountinfo_override,
            enter_namespaces,
            ready_timeout,
            os_ops,
            children: Mutex::new(BTreeMap::new()),
            barrier_seqs: Mutex::new(BTreeMap::new()),
        }
    }

    fn resolve_mountinfo_path(&self, namespace_pid: u32) -> PathBuf {
        if let Some(p) = &self.mountinfo_override {
            return p.clone();
        }
        if self.enter_namespaces && namespace_pid > 0 {
            PathBuf::from(format!("/proc/{namespace_pid}/mountinfo"))
        } else {
            PathBuf::from(PROC_MOUNTINFO_PATH)
        }
    }
}

struct KeyDirCleanupGuard {
    dir: PathBuf,
    armed: bool,
}

impl KeyDirCleanupGuard {
    fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for KeyDirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            shred_and_remove_key_dir(&self.dir);
        }
    }
}

fn write_secret_file_0600(path: &Path, content: &[u8]) -> Result<(), SessionError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|source| SessionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(content).map_err(|source| SessionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| SessionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            SessionError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn shred_and_remove_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; meta.len().min(65_536) as usize];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
        let _ = fs::remove_file(path);
    }
}

fn shred_and_remove_key_dir(dir: &Path) {
    for name in ["identity", "host.pub"] {
        shred_and_remove_file(&dir.join(name));
    }
    let _ = fs::remove_dir_all(dir);
}

fn atomic_write_session_file(
    dir: &Path,
    filename: &str,
    data: &[u8],
    mode: u32,
    chown_owner: Option<(&dyn GuestOsOps, u32, u32)>,
) -> Result<PathBuf, SessionError> {
    let target = dir.join(filename);
    let seq = CREDENTIAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{filename}.tmp.{}.{seq}", std::process::id()));

    let res: Result<(), SessionError> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|source| SessionError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.write_all(data).map_err(|source| SessionError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| SessionError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        drop(file);

        if let Some((os_ops, uid, gid)) = chown_owner {
            os_ops.chown(&tmp_path, uid, gid)?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)).map_err(|source| {
                SessionError::Io {
                    path: tmp_path.clone(),
                    source,
                }
            })?;
        }
        #[cfg(not(unix))]
        let _ = mode;

        fs::rename(&tmp_path, &target).map_err(|source| SessionError::Io {
            path: target.clone(),
            source,
        })?;
        Ok(())
    })();

    if let Err(err) = res {
        shred_and_remove_file(&tmp_path);
        return Err(err);
    }

    Ok(target)
}

impl MountRunner for LinuxSshfsMountRunner {
    fn mount_sshfs(&self, req: &SshfsMountRequest) -> Result<MountedSshfsHandle, SessionError> {
        validate_mount_id(&req.mount_id)?;
        validate_ssh_mount_credentials(
            &req.ssh_user,
            &req.ssh_private_key_openssh,
            &req.ssh_host_pubkey_openssh,
            &req.export_name,
        )?;

        // In LinuxKernel (`enter_namespaces == true`), `/run/.rt` is detached inside the
        // session's private mount namespace so sibling staging mounts never appear in
        // `/proc/self/mountinfo`. Stage ephemeral 0700 root-only SSHFS keys inside
        // `sys-state/.k/<mount_id>` (visible inside the session mntns at
        // `/run/sys-state/.k/<mount_id>` as root, unreadable by unprivileged `dev`,
        // and shredded immediately after READY).
        let (key_dir, child_identity_path, child_host_pubkey_path) = if self.enter_namespaces {
            let parent_k = req.session_root.join("sys-state").join(".k");
            fs::create_dir_all(&parent_k).map_err(|source| SessionError::Io {
                path: parent_k.clone(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&parent_k, fs::Permissions::from_mode(0o700)).map_err(
                    |source| SessionError::Io {
                        path: parent_k.clone(),
                        source,
                    },
                )?;
            }
            let dir = parent_k.join(&req.mount_id);
            let child_dir = Path::new(GUEST_SYS_STATE_DIR)
                .join(".k")
                .join(&req.mount_id);
            (dir, child_dir.join("identity"), child_dir.join("host.pub"))
        } else {
            let dir = req.session_root.join(".sshfs-keys").join(&req.mount_id);
            let id = dir.join("identity");
            let pubk = dir.join("host.pub");
            (dir, id, pubk)
        };
        fs::create_dir_all(&key_dir).map_err(|source| SessionError::Io {
            path: key_dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                SessionError::Io {
                    path: key_dir.clone(),
                    source,
                }
            })?;
        }
        let mut key_guard = KeyDirCleanupGuard::new(key_dir.clone());

        let identity_path = key_dir.join("identity");
        let host_pubkey_path = key_dir.join("host.pub");
        write_secret_file_0600(&identity_path, req.ssh_private_key_openssh.as_bytes())?;
        write_secret_file_0600(&host_pubkey_path, req.ssh_host_pubkey_openssh.as_bytes())?;

        let remote_dir = if req.export_name.starts_with('/') {
            req.export_name.clone()
        } else {
            format!("/{}", req.export_name)
        };
        let remote_spec = format!("{}@{}:{}", req.ssh_user, req.remote_host, remote_dir);

        let mountinfo_path = self.resolve_mountinfo_path(req.namespace_pid);
        let namespace_path = if self.enter_namespaces && req.namespace_pid > 0 {
            Some(PathBuf::from(format!("/proc/{}/ns/mnt", req.namespace_pid)))
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        let mut child = pty_unix::spawn_sshfs_and_wait_ready(
            &self.sshfs_bin,
            &remote_spec,
            &req.mount_point,
            req.remote_port,
            &child_identity_path,
            &child_host_pubkey_path,
            req.read_only,
            req.dev_uid,
            req.dev_gid,
            self.enter_namespaces.then_some(req.namespace_pid),
            self.ready_timeout,
        )?;

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&remote_spec, &mountinfo_path, &namespace_path);
            return Err(SessionError::MountRunner(
                "LinuxSshfsMountRunner requires Linux".to_string(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let sshfs_pid = child.id();
            // Verify mount actually appears in `mountinfo` BEFORE returning success.
            let mut conn_id = None;
            for attempt in 0..5 {
                match discover_fuse_conn_id(&mountinfo_path, &req.mount_point) {
                    Ok(Some(id)) => {
                        conn_id = Some(id);
                        break;
                    }
                    Ok(None) => {
                        if attempt < 4 {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                    Err(err) => {
                        pty_unix::terminate_and_reap_child(&mut child);
                        return Err(SessionError::MountRunner(format!(
                            "failed to verify mountinfo {}: {err}",
                            mountinfo_path.display()
                        )));
                    }
                }
            }

            let Some(verified_conn_id) = conn_id else {
                pty_unix::terminate_and_reap_child(&mut child);
                return Err(SessionError::MountRunner(format!(
                    "sshfs signaled ready but mount {} did not appear in {}",
                    req.mount_point.display(),
                    mountinfo_path.display()
                )));
            };

            // Ephemeral key material has already been loaded by sshfs prior to READY;
            // wipe and remove it immediately so private keys never linger in tmpfs.
            key_guard.disarm();
            shred_and_remove_key_dir(&key_dir);

            let key = (req.session_id.clone(), req.mount_id.clone());
            self.children
                .lock()
                .expect("sshfs children lock")
                .insert(key, child);

            Ok(MountedSshfsHandle {
                session_id: req.session_id.clone(),
                mount_id: req.mount_id.clone(),
                mount_point: req.mount_point.clone(),
                export_name: req.export_name.clone(),
                read_only: req.read_only,
                namespace_pid: req.namespace_pid,
                namespace_path,
                mountinfo_path,
                sshfs_pid: Some(sshfs_pid),
                conn_id: Some(verified_conn_id),
                key_dir: Some(key_dir),
            })
        }
    }

    fn drain_and_invalidate(
        &self,
        handle: &MountedSshfsHandle,
        phase: BarrierPhase,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
    ) -> Result<u64, SessionError> {
        let Some(expected_conn_id) = handle.conn_id else {
            return Err(SessionError::MountRunner(format!(
                "mount '{}' has no verified FUSE connection id",
                handle.mount_id
            )));
        };

        let current_conn = discover_fuse_conn_id(&handle.mountinfo_path, &handle.mount_point)
            .map_err(|e| SessionError::MountRunner(e.to_string()))?;
        if current_conn != Some(expected_conn_id) {
            return Err(SessionError::MountRunner(format!(
                "FUSE mount '{}' at {} is not active in {} (expected conn_id={}, found={current_conn:?})",
                handle.mount_id,
                handle.mount_point.display(),
                handle.mountinfo_path.display(),
                expected_conn_id
            )));
        }

        // Verify the sshfs child daemon is still alive before executing the barrier.
        let key = (handle.session_id.clone(), handle.mount_id.clone());
        if let Some(child) = self
            .children
            .lock()
            .expect("sshfs children lock")
            .get_mut(&key)
        {
            let pid = child.id();
            if global_pid_registry().peek_reaped_status(pid).is_some() {
                return Err(SessionError::MountRunner(format!(
                    "sshfs daemon (pid={pid}) for mount '{}' already exited",
                    handle.mount_id
                )));
            }
            if let Ok(Some(st)) = child.try_wait() {
                return Err(SessionError::MountRunner(format!(
                    "sshfs daemon (pid={pid}) for mount '{}' exited prematurely ({st})",
                    handle.mount_id
                )));
            }
        }

        #[cfg(target_os = "linux")]
        pty_unix::execute_linux_fuse_barrier(
            &handle.mount_point,
            self.enter_namespaces.then_some(handle.namespace_pid),
            phase,
            changed_paths,
            overflow_subtree,
        )?;

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (phase, changed_paths, overflow_subtree);
            return Err(SessionError::MountRunner(
                "LinuxSshfsMountRunner requires Linux".to_string(),
            ));
        }

        // Confirm mount did not abort mid-barrier.
        let post_conn = discover_fuse_conn_id(&handle.mountinfo_path, &handle.mount_point)
            .map_err(|e| SessionError::MountRunner(e.to_string()))?;
        if post_conn != Some(expected_conn_id) {
            return Err(SessionError::MountRunner(format!(
                "FUSE mount '{}' disappeared during {phase:?} barrier",
                handle.mount_id
            )));
        }

        let mut seqs = self.barrier_seqs.lock().expect("barrier seqs lock");
        let entry = seqs.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
        Ok(*entry)
    }

    fn unmount(&self, handle: &MountedSshfsHandle) -> Result<(), SessionError> {
        if let Some(dir) = &handle.key_dir {
            shred_and_remove_key_dir(dir);
        }

        let key = (handle.session_id.clone(), handle.mount_id.clone());
        let child = self
            .children
            .lock()
            .expect("sshfs children lock")
            .remove(&key);
        #[cfg(target_os = "linux")]
        if let Some(mut c) = child {
            pty_unix::terminate_and_reap_child(&mut c);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = child;

        if let Some(pid) = handle.sshfs_pid {
            global_pid_registry().unregister(pid);
        }

        // Idempotent targeted detach if still present in mountinfo.
        if let Ok(Some(_)) = discover_fuse_conn_id(&handle.mountinfo_path, &handle.mount_point) {
            let _ = self.os_ops.umount_in_namespace(
                &handle.mount_point,
                true,
                true,
                (handle.namespace_pid > 0).then_some(handle.namespace_pid),
                handle.namespace_path.as_deref(),
            );
        }

        self.barrier_seqs
            .lock()
            .expect("barrier seqs lock")
            .remove(&key);
        Ok(())
    }
}

/// Recorded `mount_sshfs` call captured by [`MockMountRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMountCall {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub export_name: String,
    pub read_only: bool,
    pub ssh_user: String,
    pub ssh_private_key_openssh: String,
    pub ssh_host_pubkey_openssh: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub namespace_pid: u32,
}

/// Recorded `drain_and_invalidate` call captured by [`MockMountRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedBarrierCall {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub phase: BarrierPhase,
    pub changed_paths: Vec<String>,
    pub overflow_subtree: Option<String>,
    pub returned_seq: u64,
}

/// Recorded `unmount` call captured by [`MockMountRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedUnmountCall {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub conn_id: Option<u64>,
}

#[derive(Default)]
struct MockMountState {
    mount_calls: Vec<RecordedMountCall>,
    barrier_calls: Vec<RecordedBarrierCall>,
    unmount_calls: Vec<RecordedUnmountCall>,
    active_mounts: BTreeMap<(String, String), MountedSshfsHandle>,
    barrier_seqs: BTreeMap<(String, String), u64>,
    fail_mounts: BTreeMap<String, String>,
    fail_barriers: BTreeMap<String, String>,
    fail_unmounts: BTreeMap<String, String>,
}

/// Deterministic test double for [`MountRunner`] recording mount calls, SSH
/// keys, barrier drain/invalidation calls, and unmount calls.
pub struct MockMountRunner {
    mountinfo_path: PathBuf,
    state: Mutex<MockMountState>,
}

impl MockMountRunner {
    #[must_use]
    pub fn new(mountinfo_path: PathBuf) -> Self {
        Self {
            mountinfo_path,
            state: Mutex::new(MockMountState::default()),
        }
    }

    pub fn fail_mount_for(&self, mount_id: impl Into<String>, reason: impl Into<String>) {
        self.state
            .lock()
            .expect("mock mount lock")
            .fail_mounts
            .insert(mount_id.into(), reason.into());
    }

    pub fn clear_fail_mount_for(&self, mount_id: &str) {
        self.state
            .lock()
            .expect("mock mount lock")
            .fail_mounts
            .remove(mount_id);
    }

    pub fn fail_barrier_for(&self, session_id: impl Into<String>, reason: impl Into<String>) {
        self.state
            .lock()
            .expect("mock mount lock")
            .fail_barriers
            .insert(session_id.into(), reason.into());
    }

    pub fn clear_fail_barrier_for(&self, session_id: &str) {
        self.state
            .lock()
            .expect("mock mount lock")
            .fail_barriers
            .remove(session_id);
    }

    pub fn fail_unmount_for(&self, mount_id: impl Into<String>, reason: impl Into<String>) {
        self.state
            .lock()
            .expect("mock mount lock")
            .fail_unmounts
            .insert(mount_id.into(), reason.into());
    }

    #[must_use]
    pub fn mount_calls(&self) -> Vec<RecordedMountCall> {
        self.state
            .lock()
            .expect("mock mount lock")
            .mount_calls
            .clone()
    }

    #[must_use]
    pub fn barrier_calls(&self) -> Vec<RecordedBarrierCall> {
        self.state
            .lock()
            .expect("mock mount lock")
            .barrier_calls
            .clone()
    }

    #[must_use]
    pub fn unmount_calls(&self) -> Vec<RecordedUnmountCall> {
        self.state
            .lock()
            .expect("mock mount lock")
            .unmount_calls
            .clone()
    }
}

impl MountRunner for MockMountRunner {
    fn mount_sshfs(&self, req: &SshfsMountRequest) -> Result<MountedSshfsHandle, SessionError> {
        validate_mount_id(&req.mount_id)?;
        validate_ssh_mount_credentials(
            &req.ssh_user,
            &req.ssh_private_key_openssh,
            &req.ssh_host_pubkey_openssh,
            &req.export_name,
        )?;

        let conn_id = discover_fuse_conn_id(&self.mountinfo_path, &req.mount_point)
            .ok()
            .flatten();

        let mut st = self.state.lock().expect("mock mount lock");
        st.mount_calls.push(RecordedMountCall {
            session_id: req.session_id.clone(),
            mount_id: req.mount_id.clone(),
            mount_point: req.mount_point.clone(),
            export_name: req.export_name.clone(),
            read_only: req.read_only,
            ssh_user: req.ssh_user.clone(),
            ssh_private_key_openssh: req.ssh_private_key_openssh.clone(),
            ssh_host_pubkey_openssh: req.ssh_host_pubkey_openssh.clone(),
            remote_host: req.remote_host.clone(),
            remote_port: req.remote_port,
            namespace_pid: req.namespace_pid,
        });
        if let Some(reason) = st.fail_mounts.get(&req.mount_id) {
            return Err(SessionError::MountRunner(reason.clone()));
        }

        let namespace_path = (req.namespace_pid > 0)
            .then(|| PathBuf::from(format!("/proc/{}/ns/mnt", req.namespace_pid)));
        let handle = MountedSshfsHandle {
            session_id: req.session_id.clone(),
            mount_id: req.mount_id.clone(),
            mount_point: req.mount_point.clone(),
            export_name: req.export_name.clone(),
            read_only: req.read_only,
            namespace_pid: req.namespace_pid,
            namespace_path,
            mountinfo_path: self.mountinfo_path.clone(),
            sshfs_pid: None,
            conn_id,
            key_dir: None,
        };
        st.active_mounts.insert(
            (req.session_id.clone(), req.mount_id.clone()),
            handle.clone(),
        );
        Ok(handle)
    }

    fn drain_and_invalidate(
        &self,
        handle: &MountedSshfsHandle,
        phase: BarrierPhase,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
    ) -> Result<u64, SessionError> {
        let mut st = self.state.lock().expect("mock mount lock");
        let key = (handle.session_id.clone(), handle.mount_id.clone());
        if !st.active_mounts.contains_key(&key) {
            return Err(SessionError::MountRunner(format!(
                "mount '{}' for session '{}' is not mounted",
                handle.mount_id, handle.session_id
            )));
        }
        if let Some(reason) = st.fail_barriers.get(&handle.session_id) {
            return Err(SessionError::MountRunner(reason.clone()));
        }
        let seq_entry = st.barrier_seqs.entry(key).or_insert(0);
        *seq_entry = seq_entry.saturating_add(1);
        let seq = *seq_entry;
        st.barrier_calls.push(RecordedBarrierCall {
            session_id: handle.session_id.clone(),
            mount_id: handle.mount_id.clone(),
            mount_point: handle.mount_point.clone(),
            phase,
            changed_paths: changed_paths.to_vec(),
            overflow_subtree: overflow_subtree.map(str::to_string),
            returned_seq: seq,
        });
        Ok(seq)
    }

    fn unmount(&self, handle: &MountedSshfsHandle) -> Result<(), SessionError> {
        let mut st = self.state.lock().expect("mock mount lock");
        if let Some(reason) = st.fail_unmounts.get(&handle.mount_id) {
            return Err(SessionError::MountRunner(reason.clone()));
        }
        let key = (handle.session_id.clone(), handle.mount_id.clone());
        st.active_mounts.remove(&key);
        st.barrier_seqs.remove(&key);
        st.unmount_calls.push(RecordedUnmountCall {
            session_id: handle.session_id.clone(),
            mount_id: handle.mount_id.clone(),
            mount_point: handle.mount_point.clone(),
            conn_id: handle.conn_id,
        });
        Ok(())
    }
}

/// Guest-side handle to a session's isolated `tun0` packet queues (used in tests
/// and by the Linux `tun0` device driver loop).
pub struct SessionNetEndpoint {
    /// Packets emitted by processes inside this session's `netns` toward host.
    pub tx_to_host: mpsc::Sender<Bytes>,
    /// Packets arriving from this session's `ChannelKind::NetFrame` into `netns`.
    pub rx_from_host: mpsc::Receiver<Bytes>,
}

struct SessionNetRouter {
    /// Queue carrying packets from guest `tun0` to this session's `NetFrame` stream.
    from_guest_rx: Arc<AsyncMutex<mpsc::Receiver<Bytes>>>,
    /// Queue delivering packets from this session's `NetFrame` stream to guest `tun0`.
    to_guest_tx: mpsc::Sender<Bytes>,
    /// Optional guest-side endpoint kept available until claimed by `tun0` or a test.
    guest_endpoint: Mutex<Option<SessionNetEndpoint>>,
    pump_task: Mutex<Option<JoinHandle<()>>>,
}

impl SessionNetRouter {
    fn new() -> Self {
        let (from_guest_tx, from_guest_rx) = mpsc::channel(256);
        let (to_guest_tx, to_guest_rx) = mpsc::channel(256);
        Self {
            from_guest_rx: Arc::new(AsyncMutex::new(from_guest_rx)),
            to_guest_tx,
            guest_endpoint: Mutex::new(Some(SessionNetEndpoint {
                tx_to_host: from_guest_tx,
                rx_from_host: to_guest_rx,
            })),
            pump_task: Mutex::new(None),
        }
    }

    fn take_guest_endpoint(&self) -> Option<SessionNetEndpoint> {
        self.guest_endpoint
            .lock()
            .expect("net endpoint lock")
            .take()
    }

    fn is_ready(&self) -> bool {
        !self.to_guest_tx.is_closed()
    }

    fn attach_stream(&self, session_id: String, stream: MuxStream) {
        let (reader, writer) = stream.split();
        let from_guest_rx = Arc::clone(&self.from_guest_rx);
        let to_guest_tx = self.to_guest_tx.clone();

        let task = tokio::spawn(async move {
            let sid_in = session_id.clone();
            let inbound = async move {
                while let Ok(Some(pkt)) = reader.recv().await {
                    if to_guest_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                debug!(session_id = %sid_in, "NetFrame inbound loop ended");
            };

            let sid_out = session_id;
            let outbound = async move {
                let mut rx = from_guest_rx.lock().await;
                while let Some(pkt) = rx.recv().await {
                    if writer.send_message(pkt).await.is_err() {
                        break;
                    }
                }
                let _ = writer.finish().await;
                debug!(session_id = %sid_out, "NetFrame outbound loop ended");
            };

            tokio::select! {
                () = inbound => {}
                () = outbound => {}
            }
        });

        let mut slot = self.pump_task.lock().expect("net pump lock");
        if let Some(prev) = slot.replace(task) {
            prev.abort();
        }
    }

    fn shutdown(&self) {
        if let Some(task) = self.pump_task.lock().expect("net pump lock").take() {
            task.abort();
        }
    }
}

/// Explicit start-gate pipe controlling when the session trampoline forks and
/// launches the guest workload.
///
/// - [`StartGate::go`] writes explicit byte `b'G'` before closing the pipe so
///   the trampoline proceeds to launch PID 1 / PID 2.
/// - Dropping [`StartGate`] without calling `go()` (cancellation, setup failure,
///   or supervisor crash) delivers EOF so the trampoline aborts cleanly without
///   ever launching the workload.
struct StartGate {
    #[cfg(unix)]
    write_fd: std::os::fd::OwnedFd,
}

impl StartGate {
    /// Signals explicit GO (`b'G'`) to the session trampoline so it forks PID 1
    /// and executes the guest workload.
    fn go(self) {
        #[cfg(unix)]
        {
            let mut file = fs::File::from(self.write_fd);
            let _ = file.write_all(b"G");
            let _ = file.flush();
        }
    }
}

/// Pure L2 Ethernet frame helpers bridging `IFF_TAP` (`eth0`) to raw IPv4 `NetFrame`.
pub(crate) fn extract_ipv4_from_ethernet(frame: &[u8]) -> Option<&[u8]> {
    // Minimum 14-byte Ethernet header + 20-byte IPv4 header.
    if frame.len() < 34 {
        return None;
    }
    // EtherType 0x0800 = IPv4.
    if frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < 20 || total_len > ip.len() {
        return None;
    }
    // Trim any Ethernet minimum-frame trailing padding (60-byte floor).
    Some(&ip[..total_len])
}

pub(crate) fn wrap_ipv4_in_ethernet(ipv4: &[u8], dst_mac: &[u8; 6], src_mac: &[u8; 6]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + ipv4.len());
    frame.extend_from_slice(dst_mac);
    frame.extend_from_slice(src_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(ipv4);
    frame
}

struct GatewayConnTasksGuard {
    handles: Vec<JoinHandle<()>>,
}

impl GatewayConnTasksGuard {
    fn new() -> Self {
        Self {
            handles: Vec::new(),
        }
    }

    fn push(&mut self, handle: JoinHandle<()>) {
        self.handles.retain(|h| !h.is_finished());
        self.handles.push(handle);
    }
}

impl Drop for GatewayConnTasksGuard {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            handle.abort();
        }
    }
}

async fn proxy_gateway_connection(
    session_id: String,
    tcp: tokio::net::TcpStream,
    mux: Arc<StreamMux>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = tcp.set_nodelay(true);
    let bind_bytes = match (StreamBind {
        session_id: session_id.clone(),
    })
    .encode_bytes()
    {
        Ok(b) => b,
        Err(err) => {
            warn!(session_id = %session_id, error = %err, "failed to encode gateway StreamBind");
            return;
        }
    };

    let stream = match mux.open_stream(ChannelKind::Gateway).await {
        Ok(s) => s,
        Err(err) => {
            debug!(session_id = %session_id, error = %err, "failed to open ChannelKind::Gateway stream");
            return;
        }
    };

    if let Err(err) = stream.send_message(bind_bytes).await {
        debug!(session_id = %session_id, error = %err, "failed to send Gateway StreamBind");
        let _ = stream.cancel().await;
        return;
    }

    let (mut tcp_rd, mut tcp_wr) = tcp.into_split();
    let (mux_rd, mux_wr) = stream.split();

    let tcp_to_mux = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = mux_wr.finish().await;
                    break;
                }
                Ok(n) => {
                    if mux_wr
                        .send(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = mux_wr.cancel().await;
                    break;
                }
            }
        }
    };

    let mux_to_tcp = async move {
        loop {
            match mux_rd.recv().await {
                Ok(Some(chunk)) => {
                    if tcp_wr.write_all(&chunk).await.is_err() {
                        let _ = mux_rd.cancel().await;
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tcp_wr.shutdown().await;
                    break;
                }
                Err(_) => {
                    let _ = tcp_wr.shutdown().await;
                    break;
                }
            }
        }
    };

    tokio::join!(tcp_to_mux, mux_to_tcp);
}

pub(crate) fn spawn_gateway_proxy_task(
    session_id: String,
    std_listener: std::net::TcpListener,
    mux: Weak<StreamMux>,
) -> Result<JoinHandle<()>, SessionError> {
    std_listener
        .set_nonblocking(true)
        .map_err(|e| SessionError::NetSetup(format!("gateway listener set_nonblocking: {e}")))?;
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| SessionError::NetSetup(format!("gateway listener from_std: {e}")))?;

    Ok(tokio::spawn(async move {
        let mut conn_guard = GatewayConnTasksGuard::new();
        loop {
            match listener.accept().await {
                Ok((tcp, _peer)) => {
                    let Some(mux_arc) = mux.upgrade() else {
                        debug!(session_id = %session_id, "mux dropped; stopping gateway proxy");
                        break;
                    };
                    let sid = session_id.clone();
                    conn_guard.push(tokio::spawn(async move {
                        proxy_gateway_connection(sid, tcp, mux_arc).await;
                    }));
                }
                Err(err) => {
                    debug!(session_id = %session_id, error = %err, "gateway loopback accept error");
                    break;
                }
            }
        }
    }))
}

/// Terminal status delivered from `handle_session_projection_watch` to the
/// session exit reaper.
#[derive(Debug, Clone)]
pub enum PhantomDrainOutcome {
    /// Every eligible phantom file was verified cleanly synced & durably ACKed.
    Clean,
    /// Drain failed, timed out, or saw scan/write errors. The reaper reconciles
    /// the FINAL post-exit filesystem contents against `committed_digests` (and
    /// seeded baselines), treating `failed_paths` as supplementary dirty hints.
    Incomplete {
        committed_digests: BTreeMap<String, crate::session_sync::CommittedFileDigest>,
        failed_paths: BTreeSet<String>,
    },
}

/// Retained volatile phantom mount whose unreplicated files could NOT be
/// durably preserved into `/home/dev` and therefore block VM shutdown until
/// durably recovered (by retry or host emergency pull).
#[derive(Debug, Clone)]
pub struct UnpreservedPhantom {
    pub session_id: String,
    pub paths: SessionPaths,
    pub phantom_dir: PathBuf,
    pub mount_relpath: String,
    pub pending_rel_paths: BTreeSet<PathBuf>,
    /// `true` ONLY once `pending_rel_paths` holds a verified complete inventory
    /// from post-exit reconciliation. While `false`, cleanup is strictly barred!
    pub pending_known: bool,
}

struct PhantomDrainCoord {
    /// Carries `Some(drain_deadline)` once the guest child exits so the live
    /// watcher shares the EXACT same monotonic drain deadline as cleanup.
    child_exited_tx: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
    /// Receives explicit drain completion or the exact list of pending files.
    drained_rx: Option<tokio::sync::oneshot::Receiver<PhantomDrainOutcome>>,
}

/// Active isolated session context managed by [`SessionManager`].
pub struct SessionContext {
    pub session_id: String,
    pub agent: String,
    pub pid: u32,
    pub paths: SessionPaths,
    pub workstation_enabled: bool,
    pub read_only_workspace: bool,
    pub gateway_loopback_port: u16,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    workstation_host_os: Option<String>,
    workstation_host_arch: Option<String>,
    workstation_shell: Option<String>,
    workstation_mode: Option<String>,
    namespace_mode: NamespaceMode,
    home_dir: PathBuf,
    dev_uid: u32,
    dev_gid: u32,
    os_ops: Arc<dyn GuestOsOps>,
    pty_master: Option<Arc<pty_unix::PtyMaster>>,
    exec_pipes: Mutex<Option<pty_unix::ExecPipes>>,
    exec_attach_notify: Notify,
    cancel_requested: AtomicBool,
    pty_pump_task: Mutex<Option<JoinHandle<()>>>,
    tun_pump_task: Mutex<Option<JoinHandle<()>>>,
    gateway_proxy_task: Mutex<Option<JoinHandle<()>>>,
    start_gate: Mutex<Option<StartGate>>,
    #[cfg(target_os = "linux")]
    mnt_ns_fd: Mutex<Option<std::os::fd::OwnedFd>>,
    net_router: Arc<SessionNetRouter>,
    net_ready: bool,
    mounts: Mutex<BTreeMap<String, SessionMountMeta>>,
    mounted_handles: Mutex<BTreeMap<String, MountedSshfsHandle>>,
    last_workflow_generation: Mutex<Option<u64>>,
    last_workflow_truncated: std::sync::atomic::AtomicBool,
    barrier_seq: Mutex<u64>,
    phantom_baselines: Mutex<BTreeMap<String, PhantomSeedBaseline>>,
    phantom_drain: Mutex<Option<PhantomDrainCoord>>,
    exec_stderr: Arc<Mutex<Option<String>>>,
    exited: Mutex<bool>,
}

impl Drop for SessionContext {
    fn drop(&mut self) {
        self.abort_start_gate();
        if let Ok(mut slot) = self.gateway_proxy_task.lock()
            && let Some(task) = slot.take()
        {
            task.abort();
        }
        self.shred_workstation_identity();
    }
}

impl SessionContext {
    /// Signals explicit GO (`b'G'`) on the synchronous session trampoline start
    /// gate (idempotent), allowing it to launch the guest workload.
    pub fn release_start_gate(&self) {
        if let Ok(mut slot) = self.start_gate.lock()
            && let Some(gate) = slot.take()
        {
            gate.go();
        }
    }

    /// Aborts a pending start gate (EOF without GO byte) so a cancelled or failed
    /// trampoline exits immediately without ever launching the workload.
    pub fn abort_start_gate(&self) {
        if let Ok(mut slot) = self.start_gate.lock() {
            drop(slot.take());
        }
    }

    /// Returns `true` when this session's isolated `netns`/`tun0` path and pump
    /// passed readiness verification prior to `SessionStarted`.
    #[must_use]
    pub fn is_net_ready(&self) -> bool {
        self.net_ready
    }

    /// Returns a snapshot of currently active FUSE/SSHFS mount handles for this session.
    #[must_use]
    pub fn mounted_handles(&self) -> Vec<MountedSshfsHandle> {
        self.mounted_handles
            .lock()
            .expect("mounted handles lock")
            .values()
            .cloned()
            .collect()
    }
    /// Claims the guest-side `tun0` packet endpoint for this session's isolated
    /// `netns` (usable by the real `tun0` driver or unit/integration tests).
    #[must_use]
    pub fn take_net_endpoint(&self) -> Option<SessionNetEndpoint> {
        self.net_router.take_guest_endpoint()
    }

    /// Attaches a `ChannelKind::NetFrame` stream exclusively to this session's
    /// private `tun0` bridge.
    pub fn attach_net_stream(&self, stream: MuxStream) {
        self.net_router
            .attach_stream(self.session_id.clone(), stream);
    }

    /// Attaches a `ChannelKind::Pty` stream bidirectionally to this session's PTY
    /// and releases the `--exec-trampoline` start gate.
    pub fn attach_pty_stream(&self, stream: MuxStream) -> Result<(), SessionError> {
        let Some(master) = self.pty_master.as_ref().map(Arc::clone) else {
            return Err(SessionError::Pty(
                "session has no active PTY master".to_string(),
            ));
        };
        let sid = self.session_id.clone();
        let task = tokio::spawn(async move {
            pty_unix::pump_pty_stream(sid, master, stream).await;
        });
        let mut slot = self.pty_pump_task.lock().expect("pty pump lock");
        if let Some(prev) = slot.replace(task) {
            prev.abort();
        }
        drop(slot);
        self.release_start_gate();
        Ok(())
    }

    /// Attaches a `ChannelKind::Exec` stream to this session's clean pipe I/O
    /// (when spawned with `term == "dumb"`) or non-echo PTY fallback, and
    /// releases the `--exec-trampoline` start gate.
    pub fn attach_exec_stream(&self, stream: MuxStream) -> Result<(), SessionError> {
        let sid = self.session_id.clone();
        let exec_stderr_slot = Arc::clone(&self.exec_stderr);
        let task = if let Some(pipes) = self.exec_pipes.lock().expect("exec pipes lock").take() {
            self.exec_attach_notify.notify_waiters();
            tokio::spawn(async move {
                pty_unix::pump_exec_pipes(sid, pipes, stream, exec_stderr_slot).await;
            })
        } else if let Some(master) = self.pty_master.as_ref().map(Arc::clone) {
            if let Err(err) = master.configure_exec_mode() {
                warn!(session_id = %self.session_id, error = %err, "failed to disable PTY echo/ONLCR for exec stream");
            }
            tokio::spawn(async move {
                pty_unix::pump_pty_stream(sid, master, stream).await;
            })
        } else {
            return Err(SessionError::Pty(
                "session has no active exec pipes or PTY master".to_string(),
            ));
        };

        let mut slot = self.pty_pump_task.lock().expect("pty pump lock");
        if let Some(prev) = slot.replace(task) {
            prev.abort();
        }
        drop(slot);
        self.release_start_gate();
        Ok(())
    }

    async fn wait_for_exec_attach_if_pending(&self) {
        let notified = self.exec_attach_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let still_pending = !self.cancel_requested.load(Ordering::SeqCst)
            && self.exec_pipes.lock().expect("exec pipes lock").is_some();
        if !still_pending {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
    }

    fn signal_cancel_waiters(&self) {
        self.cancel_requested.store(true, Ordering::SeqCst);
        self.exec_attach_notify.notify_waiters();
    }

    /// Attaches a pre-bound loopback `TcpListener` to forward incoming
    /// connections from this session over `ChannelKind::Gateway` on `mux`.
    pub fn attach_gateway_listener(
        &self,
        std_listener: std::net::TcpListener,
        mux: Weak<StreamMux>,
    ) -> Result<(), SessionError> {
        let task = spawn_gateway_proxy_task(self.session_id.clone(), std_listener, mux)?;
        let mut slot = self.gateway_proxy_task.lock().expect("gateway proxy lock");
        if let Some(prev) = slot.replace(task) {
            prev.abort();
        }
        Ok(())
    }

    fn write_workstation_ssh_credentials(
        &self,
        ssh_private_key_openssh: &str,
        ssh_host_pubkey_openssh: &str,
    ) -> Result<(), SessionError> {
        let id_owner = (self.namespace_mode == NamespaceMode::LinuxKernel).then_some((
            self.os_ops.as_ref(),
            self.dev_uid,
            self.dev_gid,
        ));
        let kh_owner = (self.namespace_mode == NamespaceMode::LinuxKernel).then_some((
            self.os_ops.as_ref(),
            0u32,
            0u32,
        ));

        atomic_write_session_file(
            &self.paths.sys_state_dir,
            WORKSTATION_ID_FILENAME,
            ssh_private_key_openssh.as_bytes(),
            0o400,
            id_owner,
        )?;
        let known_hosts_line = format!(
            "{} {}\n",
            SESSION_SSHFS_HOST,
            ssh_host_pubkey_openssh.trim()
        );
        if let Err(err) = atomic_write_session_file(
            &self.paths.sys_state_dir,
            WORKSTATION_KNOWN_HOSTS_FILENAME,
            known_hosts_line.as_bytes(),
            0o444,
            kh_owner,
        ) {
            self.shred_workstation_identity();
            return Err(err);
        }
        Ok(())
    }

    /// Zero-overwrites and removes `workstation_id` from this session's
    /// isolated `sys-state` directory.
    pub fn shred_workstation_identity(&self) {
        shred_and_remove_file(&self.paths.sys_state_dir.join(WORKSTATION_ID_FILENAME));
    }

    /// Resizes the session's PTY and delivers `SIGWINCH`.
    pub fn resize_pty(&self, cols: u16, rows: u16) -> Result<(), SessionError> {
        if let Some(master) = &self.pty_master {
            // `TIOCSWINSZ` on the PTY master natively delivers `SIGWINCH` to
            // the foreground process group (including inside `CLONE_NEWPID`).
            master.resize(cols, rows)?;
            return Ok(());
        }
        if !*self.exited.lock().expect("exited lock") && self.pid > 0 {
            pty_unix::signal_process_group(self.pid, libc::SIGWINCH)?;
        }
        Ok(())
    }

    /// Forwards a POSIX signal to the session process/supervisor.
    pub fn send_signal(&self, signal: i32) -> Result<(), SessionError> {
        if signal <= 0 || signal > 64 {
            return Err(SessionError::Pty(format!("invalid signal number {signal}")));
        }
        if *self.exited.lock().expect("exited lock") || self.pid == 0 {
            return Ok(());
        }
        if self.namespace_mode == NamespaceMode::LinuxKernel {
            // In LinuxKernel mode, `self.pid` is the root-ns outer supervisor which
            // forwards SIGTERM/SIGHUP into the isolated PID namespace and triggers
            // PR_SET_PDEATHSIG(SIGKILL) on SIGKILL.
            pty_unix::signal_direct_pid(self.pid, signal)
        } else {
            pty_unix::signal_process_group(self.pid, signal)
        }
    }

    /// Delivers a verified read-only (`0400`) file into this session's private
    /// `/tmp/inbox` view. Returns the neutral guest path `/tmp/inbox/<filename>`.
    pub fn deliver_inbox_file(
        &self,
        filename: &str,
        sha256_expected: &str,
        size_bytes: u64,
        data_b64: &str,
    ) -> Result<String, SessionError> {
        validate_inbox_filename(filename)?;

        let decoded =
            BASE64_STD
                .decode(data_b64)
                .map_err(|e| SessionError::InvalidInboxAttachment {
                    filename: filename.to_string(),
                    reason: format!("invalid base64 payload: {e}"),
                })?;
        if decoded.len() as u64 != size_bytes {
            return Err(SessionError::InvalidInboxAttachment {
                filename: filename.to_string(),
                reason: format!(
                    "size mismatch: header declares {size_bytes}, decoded {} bytes",
                    decoded.len()
                ),
            });
        }
        let actual_sha = sha256_hex(&decoded);
        if !actual_sha.eq_ignore_ascii_case(sha256_expected) {
            return Err(SessionError::InvalidInboxAttachment {
                filename: filename.to_string(),
                reason: format!(
                    "SHA-256 mismatch: expected {sha256_expected}, computed {actual_sha}"
                ),
            });
        }

        fs::create_dir_all(&self.paths.inbox_dir).map_err(|source| SessionError::Io {
            path: self.paths.inbox_dir.clone(),
            source,
        })?;
        let inbox_owner = (self.namespace_mode == NamespaceMode::LinuxKernel).then_some((
            self.os_ops.as_ref(),
            self.dev_uid,
            self.dev_gid,
        ));
        atomic_write_session_file(
            &self.paths.inbox_dir,
            filename,
            &decoded,
            0o400,
            inbox_owner,
        )?;

        Ok(format!("{GUEST_INBOX_DIR}/{filename}"))
    }

    /// Purges all attachments from this session's private `/tmp/inbox` directory.
    pub fn purge_inbox(&self) -> Result<usize, SessionError> {
        let mut removed = 0usize;
        if !self.paths.inbox_dir.exists() {
            return Ok(0);
        }
        for entry in fs::read_dir(&self.paths.inbox_dir).map_err(|source| SessionError::Io {
            path: self.paths.inbox_dir.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| SessionError::Io {
                path: self.paths.inbox_dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_file() || path.is_symlink() {
                fs::remove_file(&path).map_err(|source| SessionError::Io { path, source })?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Applies an atomic, fail-closed `WorkflowAssetSync` read-only generation
    /// projection into this session's workflow asset directory.
    ///
    /// Rejects:
    /// - stale/out-of-order generations,
    /// - path traversal (`..`, absolute paths, backslashes, NUL),
    /// - symlink modes (`S_IFLNK`), special file modes, setuid/setgid bits,
    /// - pre-existing symlinks escaping the projection root,
    /// - forbidden credential filenames, extensions, directories, or PEM private key headers,
    /// - base64 / SHA-256 integrity mismatches.
    pub fn apply_workflow_assets(
        &self,
        generation: u64,
        files: &[SyncedAssetFile],
    ) -> Result<PathBuf, SessionError> {
        self.apply_workflow_assets_with_truncation(generation, files, false)
    }

    pub fn apply_workflow_assets_with_truncation(
        &self,
        generation: u64,
        files: &[SyncedAssetFile],
        truncated: bool,
    ) -> Result<PathBuf, SessionError> {
        let mut gen_guard = self
            .last_workflow_generation
            .lock()
            .expect("workflow generation lock");
        if let Some(prev) = *gen_guard
            && generation <= prev
        {
            return Err(SessionError::StaleWorkflowGeneration {
                received: generation,
                current: prev,
            });
        }

        // Phase 1: Validate every file in-memory before touching disk.
        let mut validated = Vec::with_capacity(files.len());
        let mut seen_paths = BTreeSet::new();
        for f in files {
            let rel_path = validate_workflow_rel_path(&f.rel_path)?;
            if !seen_paths.insert(rel_path.clone()) {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: f.rel_path.clone(),
                    reason: "duplicate relative path in asset batch".to_string(),
                });
            }
            if is_forbidden_credential_path(&rel_path) {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: f.rel_path.clone(),
                    reason: "forbidden credential filename or directory".to_string(),
                });
            }
            let safe_mode = sanitize_readonly_asset_mode(&f.rel_path, f.mode)?;
            let decoded = BASE64_STD.decode(&f.data_b64).map_err(|e| {
                SessionError::WorkflowAssetRejected {
                    rel_path: f.rel_path.clone(),
                    reason: format!("invalid base64 data: {e}"),
                }
            })?;
            let actual_sha = sha256_hex(&decoded);
            if !actual_sha.eq_ignore_ascii_case(&f.sha256_hex) {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: f.rel_path.clone(),
                    reason: format!(
                        "SHA-256 mismatch: expected {}, got {actual_sha}",
                        f.sha256_hex
                    ),
                });
            }
            if contains_private_key_pem(&decoded) {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: f.rel_path.clone(),
                    reason: "payload contains PEM private key material".to_string(),
                });
            }
            validated.push((rel_path, safe_mode, decoded));
        }

        // Phase 2: Ensure workflow root exists and contains zero escaping symlinks.
        fs::create_dir_all(&self.paths.workflow_dir).map_err(|source| SessionError::Io {
            path: self.paths.workflow_dir.clone(),
            source,
        })?;
        verify_no_escaping_symlinks(&self.paths.workflow_dir)?;

        let staging_dir = self
            .paths
            .workflow_dir
            .join(format!(".staging-gen-{generation}"));
        if staging_dir.exists() {
            make_tree_writable_for_cleanup(&staging_dir);
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir).map_err(|source| SessionError::Io {
            path: staging_dir.clone(),
            source,
        })?;
        let canonical_staging =
            fs::canonicalize(&staging_dir).map_err(|source| SessionError::Io {
                path: staging_dir.clone(),
                source,
            })?;

        let stage_result: Result<(), SessionError> = (|| {
            let mut created_dirs = Vec::new();
            for (rel_path, mode, bytes) in &validated {
                let target = staging_dir.join(rel_path);
                if let Some(parent) = target.parent() {
                    ensure_no_symlink_components(&staging_dir, parent)?;
                    fs::create_dir_all(parent).map_err(|source| SessionError::Io {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                    let canon_parent =
                        fs::canonicalize(parent).map_err(|source| SessionError::Io {
                            path: parent.to_path_buf(),
                            source,
                        })?;
                    if !canon_parent.starts_with(&canonical_staging) {
                        return Err(SessionError::WorkflowAssetRejected {
                            rel_path: rel_path.display().to_string(),
                            reason: "resolved parent escapes staging root".to_string(),
                        });
                    }
                    created_dirs.push(parent.to_path_buf());
                }

                // Also verify that if a target already exists under live `current`,
                // no pre-planted escaping symlink was placed at the same relative path.
                let live_current = self.paths.workflow_dir.join("current");
                if live_current.exists() {
                    let live_candidate = live_current.join(rel_path);
                    if let Ok(meta) = fs::symlink_metadata(&live_candidate)
                        && meta.file_type().is_symlink()
                    {
                        return Err(SessionError::WorkflowAssetRejected {
                            rel_path: rel_path.display().to_string(),
                            reason: "symlink detected at live projection target".to_string(),
                        });
                    }
                }

                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                let mut file = opts.open(&target).map_err(|source| SessionError::Io {
                    path: target.clone(),
                    source,
                })?;
                file.write_all(bytes).map_err(|source| SessionError::Io {
                    path: target.clone(),
                    source,
                })?;
                file.sync_all().map_err(|source| SessionError::Io {
                    path: target.clone(),
                    source,
                })?;
                drop(file);

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&target, fs::Permissions::from_mode(*mode)).map_err(
                        |source| SessionError::Io {
                            path: target.clone(),
                            source,
                        },
                    )?;
                }
                #[cfg(not(unix))]
                let _ = mode;
            }

            // Lock staged subdirectories to read-only (0o555), deepest first.
            created_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
            created_dirs.dedup();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for dir in &created_dirs {
                    if dir != &staging_dir {
                        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o555));
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = stage_result {
            make_tree_writable_for_cleanup(&staging_dir);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        // Phase 3: Atomic flip to `gen-<generation>` and `current` symlink.
        let gen_name = format!("gen-{generation}");
        let gen_dir = self.paths.workflow_dir.join(&gen_name);
        if gen_dir.exists() {
            make_tree_writable_for_cleanup(&gen_dir);
            let _ = fs::remove_dir_all(&gen_dir);
        }
        fs::rename(&staging_dir, &gen_dir).map_err(|source| SessionError::Io {
            path: gen_dir.clone(),
            source,
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o555));

            let tmp_link = self
                .paths
                .workflow_dir
                .join(format!(".current.tmp.{generation}"));
            let _ = fs::remove_file(&tmp_link);
            std::os::unix::fs::symlink(&gen_name, &tmp_link).map_err(|source| {
                SessionError::Io {
                    path: tmp_link.clone(),
                    source,
                }
            })?;
            let live_link = self.paths.workflow_dir.join("current");
            fs::rename(&tmp_link, &live_link).map_err(|source| SessionError::Io {
                path: live_link,
                source,
            })?;
        }

        // Prune older generations cleanly.
        if let Ok(entries) = fs::read_dir(&self.paths.workflow_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("gen-") && name_str != gen_name {
                    let old_path = entry.path();
                    make_tree_writable_for_cleanup(&old_path);
                    let _ = fs::remove_dir_all(&old_path);
                }
            }
        }

        // In real LinuxKernel mode (when `/home/dev` exists), project safe
        // read-only regular files into `/home/dev/.{claude,codex,gemini,grok}/...`
        // copied from `gen_dir` with a persisted neutral ownership manifest,
        // without ever touching writable session history or user-owned files.
        if self.namespace_mode == NamespaceMode::LinuxKernel && self.home_dir.is_dir() {
            let rel_paths: Vec<PathBuf> = validated.iter().map(|(p, _, _)| p.clone()).collect();
            let _ = project_workflow_assets_to_home_dir_with_truncation(
                &self.home_dir,
                &gen_dir,
                &self.agent,
                generation,
                &rel_paths,
                truncated,
                self.namespace_mode,
                self.dev_uid,
                self.dev_gid,
                self.os_ops.as_ref(),
            );
        }

        *gen_guard = Some(generation);
        self.last_workflow_truncated
            .store(truncated, std::sync::atomic::Ordering::Release);
        Ok(gen_dir)
    }

    /// Returns whether the most recently applied `WorkflowAssetSync` generation
    /// withheld stale-file pruning (`true` for explicit `Some(true)` OR legacy
    /// omission `None`, `false` only for explicit `Some(false)`).
    pub fn last_workflow_truncated(&self) -> bool {
        self.last_workflow_truncated
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn publish_workstation_state(&self) -> Result<(), SessionError> {
        let mounts: Vec<SessionMountMeta> = self
            .mounts
            .lock()
            .expect("mounts lock")
            .values()
            .cloned()
            .collect();
        let host_os = self
            .workstation_host_os
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("unknown");
        let host_arch = self
            .workstation_host_arch
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("unknown");
        let shell = self
            .workstation_shell
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("/bin/sh");
        let shell_type = if shell.to_ascii_lowercase().contains("powershell")
            || host_os.eq_ignore_ascii_case("windows")
        {
            "powershell"
        } else {
            "posix"
        };
        let mode = self
            .workstation_mode
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(if !self.workstation_enabled {
                if self.read_only_workspace {
                    "read_only"
                } else {
                    "off"
                }
            } else if self.read_only_workspace {
                "read_only"
            } else {
                "standard"
            });
        let doc = serde_json::json!({
            "schema_version": 2,
            "enabled": self.workstation_enabled,
            "read_only_workspace": self.read_only_workspace,
            "mode": mode,
            "host_os": host_os,
            "host_arch": host_arch,
            "shell": shell,
            "shell_type": shell_type,
            "workspace": GUEST_WORKSPACE_DIR,
            "workspace_path": GUEST_WORKSPACE_DIR,
            "mount_root": GUEST_WORKSTATION_MNT_DIR,
            "mounts": mounts,
        });
        publish_workstation_metadata(&self.paths.sys_state_dir, &doc)?;
        Ok(())
    }

    fn record_mount(
        &self,
        meta: SessionMountMeta,
        handle: MountedSshfsHandle,
    ) -> Result<(), SessionError> {
        self.mounts
            .lock()
            .expect("mounts lock")
            .insert(meta.mount_id.clone(), meta);
        self.mounted_handles
            .lock()
            .expect("mounted handles lock")
            .insert(handle.mount_id.clone(), handle);
        self.publish_workstation_state()
    }

    fn get_mounted_handle(&self, mount_id: &str) -> Option<MountedSshfsHandle> {
        self.mounted_handles
            .lock()
            .expect("mounted handles lock")
            .get(mount_id)
            .cloned()
    }

    fn take_all_mounted_handles(&self) -> Vec<MountedSshfsHandle> {
        let mut map = self.mounted_handles.lock().expect("mounted handles lock");
        let handles: Vec<_> = map.values().cloned().collect();
        map.clear();
        handles
    }

    fn remove_mount(&self, mount_id: &str) -> Result<(), SessionError> {
        self.mounts.lock().expect("mounts lock").remove(mount_id);
        self.mounted_handles
            .lock()
            .expect("mounted handles lock")
            .remove(mount_id);
        self.publish_workstation_state()
    }

    fn advance_barrier_seq(&self, runner_seq: u64) -> u64 {
        let mut seq = self.barrier_seq.lock().expect("barrier lock");
        *seq = seq.saturating_add(1).max(runner_seq);
        *seq
    }

    /// Records a seeded baseline for a file written into this session's ephemeral
    /// phantom directory so live write-back never replays pre-seeded host bytes.
    pub fn record_phantom_baseline(&self, rel_path: String, baseline: PhantomSeedBaseline) {
        self.phantom_baselines
            .lock()
            .expect("phantom baselines lock")
            .insert(rel_path, baseline);
    }

    /// Returns a snapshot of all seeded phantom file baselines for this session.
    #[must_use]
    pub fn snapshot_phantom_baselines(&self) -> BTreeMap<String, PhantomSeedBaseline> {
        self.phantom_baselines
            .lock()
            .expect("phantom baselines lock")
            .clone()
    }

    /// Attaches a live `SessionProjectionWatch` stream to this session's clean-exit
    /// drain barrier. Returns `(child_exited_rx, drained_tx)` using a level-triggered
    /// `watch::Receiver<Option<Instant>>` carrying the shared drain deadline.
    pub fn attach_phantom_watcher(
        &self,
    ) -> (
        tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
        tokio::sync::oneshot::Sender<PhantomDrainOutcome>,
    ) {
        let exited_guard = self.exited.lock().expect("exited lock");
        let initial_deadline =
            (*exited_guard).then(|| tokio::time::Instant::now() + Duration::from_secs(12));
        let (child_exited_tx, child_exited_rx) = tokio::sync::watch::channel(initial_deadline);
        let (drained_tx, drained_rx) = tokio::sync::oneshot::channel();
        *self.phantom_drain.lock().expect("phantom drain lock") = Some(PhantomDrainCoord {
            child_exited_tx,
            drained_rx: Some(drained_rx),
        });
        drop(exited_guard);
        (child_exited_rx, drained_tx)
    }

    fn notify_phantom_child_exited(&self, drain_budget: Duration) {
        if let Some(ref coord) = *self.phantom_drain.lock().expect("phantom drain lock") {
            let deadline = tokio::time::Instant::now() + drain_budget;
            let _ = coord.child_exited_tx.send(Some(deadline));
        }
    }

    /// Signals any attached live `SessionProjectionWatch` stream with a shared
    /// `drain_budget` deadline and awaits explicit drain completion BEFORE
    /// phantom `tmpfs` staging is unmounted and `SessionExited` fires.
    pub async fn trigger_and_wait_phantom_drain(
        &self,
        drain_budget: Duration,
    ) -> PhantomDrainOutcome {
        let deadline = tokio::time::Instant::now() + drain_budget;
        let rx_opt = {
            let mut guard = self.phantom_drain.lock().expect("phantom drain lock");
            if let Some(ref mut coord) = *guard {
                let _ = coord.child_exited_tx.send(Some(deadline));
                coord.drained_rx.take()
            } else {
                None
            }
        };
        let Some(rx) = rx_opt else {
            return PhantomDrainOutcome::Clean;
        };
        // Wait up to `drain_budget + 1s` so the watcher observing `deadline` has
        // time to emit `E_PROJECTION_DRAIN_INCOMPLETE` + FIN before cleanup runs.
        match tokio::time::timeout(drain_budget + Duration::from_secs(1), rx).await {
            Ok(Ok(outcome)) => {
                if !matches!(outcome, PhantomDrainOutcome::Clean) {
                    warn!(
                        session_id = %self.session_id,
                        "live phantom session projection reported incomplete drain"
                    );
                }
                outcome
            }
            Ok(Err(_)) | Err(_) => {
                warn!(
                    session_id = %self.session_id,
                    timeout_ms = drain_budget.as_millis() as u64,
                    "timed out waiting for live phantom session projection drain before cleanup"
                );
                PhantomDrainOutcome::Incomplete {
                    committed_digests: BTreeMap::new(),
                    failed_paths: BTreeSet::new(),
                }
            }
        }
    }

    fn mark_exited(&self) {
        *self.exited.lock().expect("exited lock") = true;
        self.notify_phantom_child_exited(Duration::from_secs(12));
        self.abort_start_gate();
        self.net_router.shutdown();
        if let Some(task) = self.tun_pump_task.lock().expect("tun pump lock").take() {
            task.abort();
        }
        if let Some(task) = self
            .gateway_proxy_task
            .lock()
            .expect("gateway proxy lock")
            .take()
        {
            task.abort();
        }
        self.shred_workstation_identity();
        // `pty_pump_task` finishes naturally once the PTY master / exec pipes reach EOF
        // and the peer acknowledges stream close (bounded internally).
    }
}

/// Maximum size of a single host-seeded agent session file (16 MiB).
pub const MAX_HOME_SEED_FILE_BYTES: u64 = 16 * 1024 * 1024;

struct SeedFileStagingState {
    tmp_path: PathBuf,
    expected_offset: u64,
    total_bytes: u64,
    expected_sha256: Option<String>,
}

/// Manages all concurrent isolated sessions inside `berth-guestd`.
/// Daemon-lifetime shared phantom recovery state persisted across sequential
/// host vsock/UDS connections on warm Micro-VMs.
///
/// Tracks BOTH completed recovery failures (`unpreserved`) AND active/draining
/// phantom sessions (`in_flight_recoveries`). Updating `unpreserved` and
/// decrementing `in_flight_recoveries` under the SAME `unpreserved` mutex makes
/// the active -> unpreserved transition atomic with zero cross-connection gap.
#[derive(Debug, Default)]
pub struct SharedPhantomState {
    pub unpreserved: Mutex<BTreeMap<String, UnpreservedPhantom>>,
    pub in_flight_recoveries: std::sync::atomic::AtomicUsize,
}

impl SharedPhantomState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

struct InFlightPhantomGuard {
    shared: Arc<SharedPhantomState>,
    disarmed: bool,
}

impl InFlightPhantomGuard {
    fn enter(shared: &Arc<SharedPhantomState>) -> Self {
        shared.in_flight_recoveries.fetch_add(1, Ordering::SeqCst);
        Self {
            shared: Arc::clone(shared),
            disarmed: false,
        }
    }

    /// Atomically commits any failed `UnpreservedPhantom` and decrements
    /// `in_flight_recoveries` while holding `shared.unpreserved` lock so
    /// `has_active_or_unpreserved_phantoms()` can NEVER observe a gap.
    fn finish(mut self, unpreserved: Option<(String, UnpreservedPhantom)>) {
        let mut map = self
            .shared
            .unpreserved
            .lock()
            .expect("unpreserved_phantoms lock");
        if let Some((sid, rec)) = unpreserved {
            map.insert(sid, rec);
        }
        self.shared
            .in_flight_recoveries
            .fetch_sub(1, Ordering::SeqCst);
        drop(map);
        self.disarmed = true;
    }
}

impl Drop for InFlightPhantomGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _guard = self
                .shared
                .unpreserved
                .lock()
                .expect("unpreserved_phantoms lock");
            self.shared
                .in_flight_recoveries
                .fetch_sub(1, Ordering::SeqCst);
        }
    }
}

pub struct SessionManager {
    sessions_base_dir: PathBuf,
    home_dir: PathBuf,
    namespace_mode: NamespaceMode,
    dev_uid: u32,
    dev_gid: u32,
    os_ops: Arc<dyn GuestOsOps>,
    status_registry: Arc<StatusRegistry>,
    fuse_watchdog: Arc<FuseWatchdog>,
    mount_runner: Arc<dyn MountRunner>,
    pid_registry: Arc<ManagedPidRegistry>,
    exit_tx: mpsc::Sender<SessionExitEvent>,
    mux: Mutex<Option<Weak<StreamMux>>>,
    sessions: Mutex<BTreeMap<String, Arc<SessionContext>>>,
    starting_sessions: Mutex<BTreeSet<String>>,
    seed_staging: Mutex<BTreeMap<(String, String), SeedFileStagingState>>,
    /// Daemon-lifetime shared phantom recovery state (both in-flight recovery
    /// barriers and unpreserved volatile tmpfs inventory across sequential host connections).
    shared_phantoms: Arc<SharedPhantomState>,
}

impl SessionManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions_base_dir: PathBuf,
        namespace_mode: NamespaceMode,
        dev_uid: u32,
        dev_gid: u32,
        os_ops: Arc<dyn GuestOsOps>,
        status_registry: Arc<StatusRegistry>,
        fuse_watchdog: Arc<FuseWatchdog>,
        exit_tx: mpsc::Sender<SessionExitEvent>,
    ) -> Self {
        let mount_runner: Arc<dyn MountRunner> = match namespace_mode {
            NamespaceMode::LinuxKernel => Arc::new(LinuxSshfsMountRunner::new(Arc::clone(&os_ops))),
            NamespaceMode::Simulated => {
                Arc::new(MockMountRunner::new(PathBuf::from(PROC_MOUNTINFO_PATH)))
            }
        };
        Self::with_mount_runner(
            sessions_base_dir,
            namespace_mode,
            dev_uid,
            dev_gid,
            os_ops,
            status_registry,
            fuse_watchdog,
            mount_runner,
            exit_tx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_mount_runner(
        sessions_base_dir: PathBuf,
        namespace_mode: NamespaceMode,
        dev_uid: u32,
        dev_gid: u32,
        os_ops: Arc<dyn GuestOsOps>,
        status_registry: Arc<StatusRegistry>,
        fuse_watchdog: Arc<FuseWatchdog>,
        mount_runner: Arc<dyn MountRunner>,
        exit_tx: mpsc::Sender<SessionExitEvent>,
    ) -> Self {
        Self {
            sessions_base_dir,
            home_dir: PathBuf::from(GUEST_HOME_DIR),
            namespace_mode,
            dev_uid,
            dev_gid,
            os_ops,
            status_registry,
            fuse_watchdog,
            mount_runner,
            pid_registry: Arc::clone(global_pid_registry()),
            exit_tx,
            mux: Mutex::new(None),
            sessions: Mutex::new(BTreeMap::new()),
            starting_sessions: Mutex::new(BTreeSet::new()),
            seed_staging: Mutex::new(BTreeMap::new()),
            shared_phantoms: Arc::new(SharedPhantomState::new()),
        }
    }

    /// Attaches a daemon-lifetime shared phantom recovery state so both
    /// in-flight recovery barriers and unpreserved volatile tmpfs inventory
    /// persist across sequential vsock connections on warm Micro-VMs.
    #[must_use]
    pub fn with_shared_phantom_state(mut self, shared: Arc<SharedPhantomState>) -> Self {
        self.shared_phantoms = shared;
        self
    }

    /// Sets the guest home directory used for non-secret workflow asset projection.
    #[must_use]
    pub fn with_home_dir(mut self, home_dir: PathBuf) -> Self {
        self.home_dir = home_dir;
        self
    }

    /// Attaches the active server [`StreamMux`] so sessions with a loopback
    /// gateway port can open `ChannelKind::Gateway` proxy streams.
    pub fn attach_mux(&self, mux: &Arc<StreamMux>) {
        *self.mux.lock().expect("mux lock") = Some(Arc::downgrade(mux));
    }

    /// Detaches the active [`StreamMux`] when the transport closes.
    pub fn detach_mux(&self) {
        *self.mux.lock().expect("mux lock") = None;
    }

    /// Attaches a pre-bound loopback `TcpListener` for `session_id` using the
    /// currently attached [`StreamMux`].
    pub fn attach_gateway_listener_for_session(
        &self,
        session_id: &str,
        std_listener: std::net::TcpListener,
    ) -> Result<(), SessionError> {
        let ctx = self
            .get(session_id)
            .ok_or_else(|| SessionError::UnknownSession(session_id.to_string()))?;
        let mux_weak =
            self.mux.lock().expect("mux lock").clone().ok_or_else(|| {
                SessionError::NetSetup("no active StreamMux attached".to_string())
            })?;
        ctx.attach_gateway_listener(std_listener, mux_weak)
    }

    #[must_use]
    pub fn mount_runner(&self) -> &Arc<dyn MountRunner> {
        &self.mount_runner
    }

    #[must_use]
    pub fn pid_registry(&self) -> &Arc<ManagedPidRegistry> {
        &self.pid_registry
    }

    /// Receives one chunk of a sanitized host agent session file to seed into
    /// `<home_dir>/<rel_path>` without overwriting any existing guest file.
    /// Intermediate chunks (`eof == false`) may pass an empty `sha256_hex_expected`
    /// so hosts can short-circuit `"exists"` after chunk 0 without hashing large
    /// files; the final chunk (`eof == true`) MUST carry the 64-hex full-file
    /// SHA-256 digest. Returns `"exists"`, `"chunk_ok"`, or `"written"`.
    #[allow(clippy::too_many_arguments)]
    pub fn seed_home_file_chunk(
        &self,
        session_id: &str,
        rel_path: &str,
        offset: u64,
        total_bytes: u64,
        sha256_hex_expected: &str,
        mtime_secs: Option<i64>,
        data_b64: &str,
        eof: bool,
    ) -> Result<String, SessionError> {
        let Some(ctx) = self.get(session_id) else {
            return Err(SessionError::UnknownSession(session_id.to_string()));
        };
        let clean_rel = validate_seed_home_session_rel_path(rel_path)?;
        if total_bytes == 0 || total_bytes > MAX_HOME_SEED_FILE_BYTES {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: format!(
                    "seed file size {total_bytes} outside allowed 1..={MAX_HOME_SEED_FILE_BYTES} bytes"
                ),
            });
        }
        let valid_sha_hex = sha256_hex_expected.len() == 64
            && sha256_hex_expected.bytes().all(|b| b.is_ascii_hexdigit());
        if (eof && !valid_sha_hex) || (!eof && !sha256_hex_expected.is_empty() && !valid_sha_hex) {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: "invalid SHA-256 hex digest".to_string(),
            });
        }

        // Route writes into this session's ephemeral phantom `tmpfs` when active
        // (leaving legacy files in `self.home_dir` 100% untouched and avoiding
        // cross-device `EXDEV` by staging under `<phantom_dir>/.seed-tmp`).
        let (target_root, target_rel, stage_rel, is_phantom_target) =
            if let (Some(phantom_dir), Some(mount_rel)) = (
                ctx.paths.session_phantom_dir.as_ref(),
                ctx.paths.session_phantom_mount_relpath.as_deref(),
            ) && let Ok(stripped) = clean_rel.strip_prefix(mount_rel)
                && !stripped.as_os_str().is_empty()
            {
                (
                    phantom_dir.clone(),
                    stripped.to_path_buf(),
                    PathBuf::from(".seed-tmp"),
                    true,
                )
            } else {
                (
                    self.home_dir.clone(),
                    clean_rel.clone(),
                    PathBuf::from(SYNC_MANIFEST_REL_DIR).join(".seed-tmp"),
                    false,
                )
            };

        // Refuse symlink traversal anywhere under `<target_root>/<target_rel>`.
        ensure_seed_path_no_symlinks(&target_root, &target_rel, rel_path)?;
        let dest = target_root.join(&target_rel);

        // If the destination file already exists (even if currently 0 bytes),
        // NEVER overwrite it!
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: "destination path exists and is not a regular file".to_string(),
                });
            }
            self.discard_seed_staging_entry(session_id, rel_path);
            return Ok("exists".to_string());
        }

        let decoded =
            BASE64_STD
                .decode(data_b64)
                .map_err(|e| SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: format!("invalid base64 chunk: {e}"),
                })?;
        let end_offset = offset.checked_add(decoded.len() as u64).ok_or_else(|| {
            SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: "chunk offset overflow".to_string(),
            }
        })?;
        if end_offset > total_bytes || end_offset > MAX_HOME_SEED_FILE_BYTES {
            self.discard_seed_staging_entry(session_id, rel_path);
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: format!("chunk end {end_offset} exceeds total_bytes {total_bytes}"),
            });
        }

        ensure_seed_path_no_symlinks(&target_root, &stage_rel, ".seed-tmp")?;
        let stage_dir = target_root.join(&stage_rel);
        create_dirs_owned(
            &target_root,
            &stage_rel,
            self.namespace_mode,
            self.dev_uid,
            self.dev_gid,
            self.os_ops.as_ref(),
        )?;

        let key = (session_id.to_string(), rel_path.to_string());
        if offset == 0 {
            self.discard_seed_staging_entry(session_id, rel_path);
            let seq = CREDENTIAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_path = stage_dir.join(format!(".seed.{}.{seq}.tmp", std::process::id()));
            let write_res: Result<(), SessionError> = (|| {
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = opts.open(&tmp_path).map_err(|source| SessionError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
                file.write_all(&decoded)
                    .map_err(|source| SessionError::Io {
                        path: tmp_path.clone(),
                        source,
                    })?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            self.seed_staging.lock().expect("seed_staging lock").insert(
                key.clone(),
                SeedFileStagingState {
                    tmp_path,
                    expected_offset: decoded.len() as u64,
                    total_bytes,
                    expected_sha256: (!sha256_hex_expected.is_empty())
                        .then(|| sha256_hex_expected.to_ascii_lowercase()),
                },
            );
        } else {
            let mut staging = self.seed_staging.lock().expect("seed_staging lock");
            let Some(entry) = staging.get_mut(&key) else {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: format!(
                        "received non-zero chunk offset {offset} with no active staging file"
                    ),
                });
            };
            let sha_mismatch = match (&entry.expected_sha256, sha256_hex_expected.is_empty()) {
                (Some(prev), false) => !prev.eq_ignore_ascii_case(sha256_hex_expected),
                _ => false,
            };
            if entry.expected_offset != offset || entry.total_bytes != total_bytes || sha_mismatch {
                let expected_offset = entry.expected_offset;
                let bad_tmp = entry.tmp_path.clone();
                staging.remove(&key);
                drop(staging);
                let _ = fs::remove_file(&bad_tmp);
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: format!(
                        "non-contiguous offset or mismatched metadata (expected offset {expected_offset}, got {offset})"
                    ),
                });
            }
            if !sha256_hex_expected.is_empty() && entry.expected_sha256.is_none() {
                entry.expected_sha256 = Some(sha256_hex_expected.to_ascii_lowercase());
            }
            let tmp_path = entry.tmp_path.clone();
            let append_res: Result<(), SessionError> = (|| {
                let mut file =
                    OpenOptions::new()
                        .append(true)
                        .open(&tmp_path)
                        .map_err(|source| SessionError::Io {
                            path: tmp_path.clone(),
                            source,
                        })?;
                file.write_all(&decoded)
                    .map_err(|source| SessionError::Io {
                        path: tmp_path.clone(),
                        source,
                    })?;
                Ok(())
            })();
            if let Err(err) = append_res {
                staging.remove(&key);
                drop(staging);
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            entry.expected_offset = end_offset;
        }

        if !eof {
            return Ok("chunk_ok".to_string());
        }

        let Some(state) = self
            .seed_staging
            .lock()
            .expect("seed_staging lock")
            .remove(&key)
        else {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: "missing staged seed file on EOF".to_string(),
            });
        };

        let finalize_res: Result<String, SessionError> = (|| {
            if state.expected_offset != state.total_bytes {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: format!(
                        "seed file truncated: received {} of {} bytes",
                        state.expected_offset, state.total_bytes
                    ),
                });
            }
            let final_expected_sha = sha256_hex_expected.to_ascii_lowercase();
            if let Some(ref staged_sha) = state.expected_sha256
                && !staged_sha.eq_ignore_ascii_case(&final_expected_sha)
            {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: format!(
                        "SHA-256 metadata mismatch across chunks: staged {staged_sha}, final {final_expected_sha}"
                    ),
                });
            }
            let raw = fs::read(&state.tmp_path).map_err(|source| SessionError::Io {
                path: state.tmp_path.clone(),
                source,
            })?;
            let actual_sha = sha256_hex(&raw);
            if !actual_sha.eq_ignore_ascii_case(&final_expected_sha) {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_path.to_string(),
                    reason: format!(
                        "SHA-256 mismatch: expected {final_expected_sha}, computed {actual_sha}"
                    ),
                });
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&state.tmp_path, fs::Permissions::from_mode(0o600)).map_err(
                    |source| SessionError::Io {
                        path: state.tmp_path.clone(),
                        source,
                    },
                )?;
            }
            if self.namespace_mode == NamespaceMode::LinuxKernel {
                self.os_ops
                    .chown(&state.tmp_path, self.dev_uid, self.dev_gid)?;
            }
            let f = OpenOptions::new()
                .write(true)
                .open(&state.tmp_path)
                .map_err(|source| SessionError::Io {
                    path: state.tmp_path.clone(),
                    source,
                })?;
            if let Some(secs) = mtime_secs {
                let secs_u64 =
                    u64::try_from(secs).map_err(|_| SessionError::WorkflowAssetRejected {
                        rel_path: rel_path.to_string(),
                        reason: format!("invalid negative mtime_secs {secs}"),
                    })?;
                let target_time = std::time::UNIX_EPOCH
                    .checked_add(Duration::from_secs(secs_u64))
                    .ok_or_else(|| SessionError::WorkflowAssetRejected {
                        rel_path: rel_path.to_string(),
                        reason: format!("mtime_secs {secs} overflows SystemTime"),
                    })?;
                f.set_times(fs::FileTimes::new().set_modified(target_time))
                    .map_err(|source| SessionError::Io {
                        path: state.tmp_path.clone(),
                        source,
                    })?;
            }
            // Durably commit data blocks and inode metadata before publishing
            // via hard_link so a power cut cannot leave a 0-byte ext4 delalloc file.
            f.sync_all().map_err(|source| SessionError::Io {
                path: state.tmp_path.clone(),
                source,
            })?;
            drop(f);

            if let Some(parent_rel) = target_rel.parent()
                && !parent_rel.as_os_str().is_empty()
            {
                create_dirs_owned(
                    &target_root,
                    parent_rel,
                    self.namespace_mode,
                    self.dev_uid,
                    self.dev_gid,
                    self.os_ops.as_ref(),
                )?;
            }

            ensure_seed_path_no_symlinks(&target_root, &target_rel, rel_path)?;
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(SessionError::WorkflowAssetRejected {
                        rel_path: rel_path.to_string(),
                        reason: "destination path is not a regular file".to_string(),
                    });
                }
                let _ = fs::remove_file(&state.tmp_path);
                return Ok("exists".to_string());
            }

            match fs::hard_link(&state.tmp_path, &dest) {
                Ok(()) => {
                    let _ = fs::remove_file(&state.tmp_path);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&state.tmp_path);
                    return Ok("exists".to_string());
                }
                Err(source) => {
                    return Err(SessionError::Io {
                        path: dest.clone(),
                        source,
                    });
                }
            }
            if let Some(dest_parent) = dest.parent() {
                let dir_f = fs::File::open(dest_parent).map_err(|source| SessionError::Io {
                    path: dest_parent.to_path_buf(),
                    source,
                })?;
                dir_f.sync_all().map_err(|source| SessionError::Io {
                    path: dest_parent.to_path_buf(),
                    source,
                })?;
            }
            if is_phantom_target && let Ok(meta) = fs::symlink_metadata(&dest) {
                let (dev, inode) = seed_file_dev_ino(&meta);
                ctx.record_phantom_baseline(
                    rel_path.to_string(),
                    PhantomSeedBaseline {
                        dev,
                        inode,
                        seeded_bytes: meta.len(),
                        sha256_hex: actual_sha,
                        committed_sha256: Some(crate::session_sync::sha256_raw(&raw)),
                    },
                );
            }
            Ok("written".to_string())
        })();

        if finalize_res.is_err() {
            let _ = fs::remove_file(&state.tmp_path);
        }
        finalize_res
    }

    fn discard_seed_staging_entry(&self, session_id: &str, rel_path: &str) {
        let removed = self
            .seed_staging
            .lock()
            .expect("seed_staging lock")
            .remove(&(session_id.to_string(), rel_path.to_string()));
        if let Some(state) = removed {
            let _ = fs::remove_file(&state.tmp_path);
        }
    }

    fn discard_all_seed_staging_for_session(&self, session_id: &str) {
        let mut guard = self.seed_staging.lock().expect("seed_staging lock");
        let keys: Vec<(String, String)> = guard
            .keys()
            .filter(|(sid, _)| sid == session_id)
            .cloned()
            .collect();
        for k in keys {
            if let Some(state) = guard.remove(&k) {
                let _ = fs::remove_file(&state.tmp_path);
            }
        }
    }

    /// Allocates isolated session directories, namespace mount/network plan,
    /// status publisher, workstation prompt, spawns the session's PTY child,
    /// and verifies `tun0` netns configuration + pump task readiness BEFORE
    /// returning `Ok(ctx)` (so `SessionStarted` is never emitted prematurely).
    pub async fn start_session(
        self: &Arc<Self>,
        spec: StartSessionSpec,
    ) -> Result<Arc<SessionContext>, SessionError> {
        validate_session_id(&spec.session_id)?;
        if spec.argv.is_empty() || spec.argv[0].trim().is_empty() {
            return Err(SessionError::InvalidArgv(
                "argv must contain a non-empty program name".to_string(),
            ));
        }

        // Atomically reserve `spec.session_id` across concurrent `start_session` calls.
        {
            let map = self.sessions.lock().expect("sessions lock");
            let mut starting = self
                .starting_sessions
                .lock()
                .expect("starting_sessions lock");
            if map.contains_key(&spec.session_id) || !starting.insert(spec.session_id.clone()) {
                return Err(SessionError::DuplicateSession(spec.session_id));
            }
        }
        struct StartReservationGuard<'a> {
            set: &'a Mutex<BTreeSet<String>>,
            sid: String,
        }
        impl Drop for StartReservationGuard<'_> {
            fn drop(&mut self) {
                self.set
                    .lock()
                    .expect("starting_sessions lock")
                    .remove(&self.sid);
            }
        }
        let _start_reservation = StartReservationGuard {
            set: &self.starting_sessions,
            sid: spec.session_id.clone(),
        };

        let validated_ephemeral_mount = match spec.ephemeral_session_mount_relpath.as_deref() {
            Some(raw) => Some(validate_ephemeral_session_mount_relpath(raw)?),
            None => None,
        };
        let paths = self.prepare_session_dirs(&spec.session_id, validated_ephemeral_mount)?;

        // Register per-session atomic status publisher pointing at THIS session's
        // isolated sys-state directory (never shared with sibling sessions!).
        if let Err(err) = self
            .status_registry
            .register_session(&spec.session_id, paths.sys_state_dir.clone())
        {
            self.cleanup_session_staging(&paths);
            return Err(err.into());
        }

        // Publish optional workstation prompt atomically to neutral
        // `/run/sys-state/workstation-prompt.txt` (`0444`).
        if let Some(prompt_text) = &spec.prompt_content
            && let Err(err) = publish_workstation_prompt(&paths.sys_state_dir, prompt_text)
        {
            self.status_registry.unregister_session(&spec.session_id);
            self.cleanup_session_staging(&paths);
            return Err(err.into());
        }

        // Record & verify namespace + `tun0` setup when running in Simulated mode
        // BEFORE spawning or emitting `SessionStarted`.
        if self.namespace_mode == NamespaceMode::Simulated {
            let sim_res: Result<(), SessionError> = (|| {
                self.os_ops.unshare_mnt_net()?;
                self.record_simulated_namespace_mounts(&paths, spec.read_only_workspace)?;
                self.os_ops
                    .configure_tun_interface(
                        SESSION_TUN_IFNAME,
                        SESSION_TUN_IPV4_CIDR,
                        SESSION_TUN_MTU,
                    )
                    .map_err(|e| SessionError::NetSetup(e.to_string()))?;
                Ok(())
            })();
            if let Err(err) = sim_res {
                self.status_registry.unregister_session(&spec.session_id);
                self.cleanup_session_staging(&paths);
                return Err(err);
            }
        }

        // Synchronize guest system timezone and locale onto the disposable
        // writable ext4 rootfs in LinuxKernel mode; in Simulated mode enforce
        // all validation / strict_region checks without mutating the host `/`.
        let regional_res = match self.namespace_mode {
            NamespaceMode::LinuxKernel => apply_guest_regional_system_config(
                Path::new("/"),
                spec.timezone.as_deref(),
                spec.locale.as_deref(),
                spec.strict_region,
                is_locale_available,
            ),
            NamespaceMode::Simulated => validate_simulated_regional_config(
                &paths.root,
                spec.timezone.as_deref(),
                spec.locale.as_deref(),
                spec.strict_region,
                is_locale_available,
            ),
        };
        let applied_region = match regional_res {
            Ok(cfg) => cfg,
            Err(err) => {
                self.status_registry.unregister_session(&spec.session_id);
                self.cleanup_session_staging(&paths);
                return Err(err);
            }
        };

        // Build strictly neutral child environment (ZERO `berth` env vars,
        // ZERO leaked `session_token`), honoring ONLY validated regional
        // timezone/locale (never injecting an unavailable timezone in non-strict mode).
        let mut child_env = sanitize_guest_env_with_region(
            &spec.env,
            &spec.term,
            GUEST_HOME_DIR,
            applied_region.timezone.as_deref(),
            applied_region.locale.as_deref(),
        );
        if spec.timezone.is_some() && applied_region.timezone.is_none() {
            child_env.remove("TZ");
        }

        // In real LinuxKernel mode, idempotently merge safe writable home
        // defaults (statusLine, onboarding/workspace trust) for the agent
        // without clobbering user preferences or following symlinks.
        // Hold BOTH `sessions` and `starting_sessions` locks (same lock order
        // as reservation above) across empty-transcript pruning so no concurrent
        // sibling can start or transition while stale 0-byte `.jsonl` files are
        // unlinked.
        if self.namespace_mode == NamespaceMode::LinuxKernel && self.home_dir.is_dir() {
            let sessions_guard = self.sessions.lock().expect("sessions lock");
            let starting_guard = self
                .starting_sessions
                .lock()
                .expect("starting_sessions lock");
            let allow_empty_prune = sessions_guard.is_empty() && starting_guard.len() <= 1;
            seed_guest_agent_home_defaults(
                &self.home_dir,
                Path::new(GUEST_TOOLS_DIR),
                &spec.agent,
                self.dev_uid,
                self.dev_gid,
                self.namespace_mode,
                self.os_ops.as_ref(),
                allow_empty_prune,
            );
            drop(starting_guard);
            drop(sessions_guard);
        }

        // Resolve working directory safely.
        let spawn_cwd = match self.resolve_spawn_cwd(&paths, &spec.guest_cwd) {
            Ok(cwd) => cwd,
            Err(err) => {
                self.status_registry.unregister_session(&spec.session_id);
                self.cleanup_session_staging(&paths);
                return Err(err);
            }
        };

        let use_pipes = spec.term.eq_ignore_ascii_case("dumb");

        // Spawn PTY or pipe-attached child process under `pid_registry.lock_spawn()` so
        // PID-1 `reap_zombies()` can NEVER reap this child before registration!
        let spawn_res = {
            let _spawn_guard = self.pid_registry.lock_spawn();
            pty_unix::spawn_session_process(
                &spec.argv,
                &child_env,
                &spawn_cwd,
                use_pipes,
                spec.cols.max(1),
                spec.rows.max(1),
                self.namespace_mode,
                &self.sessions_base_dir,
                &paths,
                spec.read_only_workspace,
                self.dev_uid,
                self.dev_gid,
            )
            .map(|(pid, session_io, start_gate, child)| {
                let managed_exit_rx = self.pid_registry.register_locked(pid);
                (pid, session_io, start_gate, child, managed_exit_rx)
            })
        };
        let (pid, session_io, start_gate, mut child, mut managed_exit_rx) = match spawn_res {
            Ok(tup) => tup,
            Err(err) => {
                self.status_registry.unregister_session(&spec.session_id);
                self.cleanup_session_staging(&paths);
                return Err(err);
            }
        };

        #[cfg(target_os = "linux")]
        let retained_mnt_ns_fd = if self.namespace_mode == NamespaceMode::LinuxKernel && pid > 0 {
            pty_unix::open_pid_mnt_ns_fd(pid).ok()
        } else {
            None
        };

        let net_router = Arc::new(SessionNetRouter::new());

        // Verify `tun0` netns configuration, default route, loopback gateway listener,
        // and pump task readiness BEFORE registering the session or sending
        // `SessionStarted` (fail closed!).
        #[cfg(target_os = "linux")]
        let (tun_pump_task, gateway_proxy_task) = if self.namespace_mode
            == NamespaceMode::LinuxKernel
        {
            if pid == 0 {
                self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                    .await;
                drop(start_gate);
                return Err(SessionError::NetSetup(
                    "spawned session has invalid pid 0".to_string(),
                ));
            }
            let gw_port = spec.gateway_loopback_port;
            let tun_setup = tokio::task::spawn_blocking(move || {
                pty_unix::open_tun_in_pid_netns(
                    pid,
                    SESSION_TUN_IFNAME,
                    SESSION_TUN_IPV4_CIDR,
                    SESSION_TUN_MTU,
                    gw_port,
                )
            })
            .await
            .map_err(|e| SessionError::NetSetup(format!("tun setup join error: {e}")))
            .and_then(|r| r);

            let (tun_fd, gateway_listener) = match tun_setup {
                Ok(pair) => pair,
                Err(err) => {
                    self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                        .await;
                    drop(start_gate);
                    return Err(err);
                }
            };

            let Some(ep) = net_router.take_guest_endpoint() else {
                self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                    .await;
                drop(start_gate);
                return Err(SessionError::NetSetup(
                    "session net router endpoint unavailable".to_string(),
                ));
            };

            let tun_handle =
                match pty_unix::spawn_linux_tun_pump(spec.session_id.clone(), tun_fd, ep).await {
                    Ok(handle) => handle,
                    Err(err) => {
                        self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                            .await;
                        drop(start_gate);
                        return Err(err);
                    }
                };

            let gw_handle = if let Some(std_listener) = gateway_listener {
                let mux_weak = self.mux.lock().expect("mux lock").clone();
                if let Some(mw) = mux_weak {
                    match spawn_gateway_proxy_task(spec.session_id.clone(), std_listener, mw) {
                        Ok(h) => Some(h),
                        Err(err) => {
                            tun_handle.abort();
                            self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                                .await;
                            drop(start_gate);
                            return Err(err);
                        }
                    }
                } else {
                    warn!(
                        session_id = %spec.session_id,
                        port = gw_port,
                        "gateway loopback port requested without attached StreamMux"
                    );
                    None
                }
            } else {
                None
            };

            (Some(tun_handle), gw_handle)
        } else {
            if !net_router.is_ready() {
                self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                    .await;
                drop(start_gate);
                return Err(SessionError::NetSetup(
                    "simulated session net router is not ready".to_string(),
                ));
            }
            (None, None)
        };
        #[cfg(not(target_os = "linux"))]
        let (tun_pump_task, gateway_proxy_task): (
            Option<JoinHandle<()>>,
            Option<JoinHandle<()>>,
        ) = {
            if self.namespace_mode == NamespaceMode::LinuxKernel {
                self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                    .await;
                drop(start_gate);
                return Err(SessionError::NetSetup(
                    "LinuxKernel netns tun0 requires Linux".to_string(),
                ));
            }
            if !net_router.is_ready() {
                self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                    .await;
                drop(start_gate);
                return Err(SessionError::NetSetup(
                    "simulated session net router is not ready".to_string(),
                ));
            }
            (None, None)
        };

        let (pty_master, exec_pipes) = match session_io {
            pty_unix::SessionIo::Pty(master) => (Some(Arc::new(master)), None),
            pty_unix::SessionIo::Pipes(pipes) => (None, Some(pipes)),
        };

        let ctx = Arc::new(SessionContext {
            session_id: spec.session_id.clone(),
            agent: spec.agent.clone(),
            pid,
            paths: paths.clone(),
            workstation_enabled: spec.workstation_enabled,
            read_only_workspace: spec.read_only_workspace,
            gateway_loopback_port: spec.gateway_loopback_port,
            timezone: applied_region.timezone.clone(),
            locale: applied_region.locale.clone().or(spec.locale.clone()),
            workstation_host_os: spec.workstation_host_os.clone(),
            workstation_host_arch: spec.workstation_host_arch.clone(),
            workstation_shell: spec.workstation_shell.clone(),
            workstation_mode: spec.workstation_mode.clone(),
            namespace_mode: self.namespace_mode,
            home_dir: self.home_dir.clone(),
            dev_uid: self.dev_uid,
            dev_gid: self.dev_gid,
            os_ops: Arc::clone(&self.os_ops),
            pty_master,
            exec_pipes: Mutex::new(exec_pipes),
            exec_attach_notify: Notify::new(),
            cancel_requested: AtomicBool::new(false),
            pty_pump_task: Mutex::new(None),
            tun_pump_task: Mutex::new(tun_pump_task),
            gateway_proxy_task: Mutex::new(gateway_proxy_task),
            start_gate: Mutex::new(start_gate),
            #[cfg(target_os = "linux")]
            mnt_ns_fd: Mutex::new(retained_mnt_ns_fd),
            net_router,
            net_ready: true,
            mounts: Mutex::new(BTreeMap::new()),
            mounted_handles: Mutex::new(BTreeMap::new()),
            last_workflow_generation: Mutex::new(None),
            last_workflow_truncated: std::sync::atomic::AtomicBool::new(false),
            barrier_seq: Mutex::new(0),
            phantom_baselines: Mutex::new(BTreeMap::new()),
            phantom_drain: Mutex::new(None),
            exec_stderr: Arc::new(Mutex::new(None)),
            exited: Mutex::new(false),
        });
        if let Err(err) = ctx.publish_workstation_state() {
            ctx.mark_exited();
            self.cleanup_failed_start(&spec.session_id, pid, &mut child, &paths)
                .await;
            return Err(err);
        }

        {
            let mut map = self.sessions.lock().expect("sessions lock");
            map.insert(spec.session_id.clone(), Arc::clone(&ctx));
        }

        // Enter the cross-connection in-flight phantom recovery barrier BEFORE
        // spawning the reaper task so there is zero window across host reconnects
        // where a draining phantom session could be missed by `Shutdown`.
        let phantom_barrier_guard = paths
            .session_phantom_dir
            .as_ref()
            .map(|_| InFlightPhantomGuard::enter(&self.shared_phantoms));

        // Spawn background exit reaper coordinated with `ManagedPidRegistry` so
        // PID-1 `reap_zombies()` NEVER steals or drops exit status from `child.wait()`.
        let mgr = Arc::clone(self);
        let sid = spec.session_id.clone();
        let ctx_weak = Arc::downgrade(&ctx);
        let exit_tx = self.exit_tx.clone();
        let pid_registry = Arc::clone(&self.pid_registry);
        tokio::spawn(async move {
            let mut phantom_guard = phantom_barrier_guard;
            let (exit_code, signal) = tokio::select! {
                status = child.wait() => {
                    match status {
                        Ok(st) => decode_exit_status(st),
                        Err(err) => {
                            if let Some(reaped) = pid_registry.take_reaped_status(pid) {
                                (reaped.exit_code, reaped.signal)
                            } else if let Ok(reaped) = managed_exit_rx.await {
                                (reaped.exit_code, reaped.signal)
                            } else {
                                warn!(session_id = %sid, pid, error = %err, "failed waiting for session child");
                                (1, None)
                            }
                        }
                    }
                }
                Ok(reaped) = &mut managed_exit_rx => {
                    // Central PID-1 reaper captured this managed child's exact status.
                    let _ = child.try_wait();
                    (reaped.exit_code, reaped.signal)
                }
            };
            pid_registry.unregister(pid);

            let captured_stderr = if let Some(c) = ctx_weak.upgrade() {
                // If a fast non-interactive exec command exited before the host
                // opened ChannelKind::Exec to drain its buffered pipes, wait
                // briefly for attach and pipe drain before emitting SessionExited.
                c.wait_for_exec_attach_if_pending().await;
                let pump_handle = c.pty_pump_task.lock().expect("pty pump lock").take();
                if let Some(handle) = pump_handle {
                    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
                }
                c.exec_stderr.lock().expect("exec stderr lock").clone()
            } else {
                None
            };

            let (remaining_handles, drain_outcome, baselines) = if let Some(c) = ctx_weak.upgrade()
            {
                c.mark_exited();
                // Drain any live ephemeral phantom write-back stream under a
                // shared 12s deadline BEFORE unmounting `session_phantom_dir`
                // or emitting `SessionExited`!
                let outcome = c
                    .trigger_and_wait_phantom_drain(Duration::from_secs(12))
                    .await;
                let base = c.snapshot_phantom_baselines();
                (c.take_all_mounted_handles(), outcome, base)
            } else {
                (Vec::new(), PhantomDrainOutcome::Clean, BTreeMap::new())
            };
            let mut keep_phantom_on_cleanup = false;
            let mut recovery_failed_reason: Option<String> = None;
            let mut unpreserved_entry: Option<(String, UnpreservedPhantom)> = None;
            if let PhantomDrainOutcome::Incomplete {
                committed_digests,
                failed_paths,
            } = drain_outcome
                && let Some(ref phantom_dir) = paths.session_phantom_dir
            {
                let mount_rel = paths.session_phantom_mount_relpath.as_deref().unwrap_or("");
                let (preserved, remaining_rel_paths, err_note) =
                    preserve_unreplicated_phantom_files(
                        phantom_dir,
                        mount_rel,
                        &mgr.home_dir,
                        &sid,
                        &committed_digests,
                        &baselines,
                        &failed_paths,
                    );
                if !preserved {
                    keep_phantom_on_cleanup = true;
                    let reason = format!(
                        "session '{sid}' failed both host projection write-back and durable guest /home/dev recovery ({}); retaining volatile phantom mount at {} and blocking automatic VM shutdown",
                        err_note
                            .as_deref()
                            .unwrap_or("I/O error during recovery copy"),
                        phantom_dir.display()
                    );
                    recovery_failed_reason = Some(reason);
                    unpreserved_entry = Some((
                        sid.clone(),
                        UnpreservedPhantom {
                            session_id: sid.clone(),
                            paths: paths.clone(),
                            phantom_dir: phantom_dir.clone(),
                            mount_relpath: mount_rel.to_string(),
                            pending_known: !remaining_rel_paths.is_empty(),
                            pending_rel_paths: remaining_rel_paths,
                        },
                    ));
                    warn!(
                        session_id = %sid,
                        phantom_dir = %phantom_dir.display(),
                        "durable phantom recovery failed; preserving phantom mount intact and blocking VM shutdown until recovered"
                    );
                }
            }
            // Atomically commit any failed unpreserved entry AND release the
            // cross-connection in-flight phantom recovery barrier BEFORE removing
            // from `mgr.sessions`.
            if let Some(guard) = phantom_guard.take() {
                guard.finish(unpreserved_entry);
            } else if let Some((unp_sid, unp_rec)) = unpreserved_entry {
                mgr.shared_phantoms
                    .unpreserved
                    .lock()
                    .expect("unpreserved_phantoms lock")
                    .insert(unp_sid, unp_rec);
            }
            let _ = mgr.fuse_watchdog.abort_session_mounts(&sid);
            if !remaining_handles.is_empty() {
                let runner = Arc::clone(&mgr.mount_runner);
                let _ = tokio::task::spawn_blocking(move || {
                    for handle in remaining_handles {
                        let _ = runner.unmount(&handle);
                    }
                })
                .await;
            }
            #[cfg(target_os = "linux")]
            if let Some(c) = ctx_weak.upgrade() {
                drop(c.mnt_ns_fd.lock().expect("mnt_ns_fd lock").take());
            }
            mgr.discard_all_seed_staging_for_session(&sid);
            mgr.status_registry.unregister_session(&sid);
            mgr.cleanup_session_staging_with_options(&paths, !keep_phantom_on_cleanup);
            mgr.sessions.lock().expect("sessions lock").remove(&sid);
            let _ = exit_tx
                .send(SessionExitEvent {
                    session_id: sid.clone(),
                    exit_code,
                    signal,
                    stderr: captured_stderr,
                    recovery_failed_reason,
                })
                .await;
            info!(session_id = %sid, exit_code, ?signal, "session exited");
        });

        Ok(ctx)
    }

    async fn cleanup_failed_start(
        &self,
        session_id: &str,
        pid: u32,
        child: &mut tokio::process::Child,
        paths: &SessionPaths,
    ) {
        if pid > 0 {
            let _ = if self.namespace_mode == NamespaceMode::LinuxKernel {
                pty_unix::signal_direct_pid(pid, libc::SIGKILL)
            } else {
                pty_unix::signal_process_group(pid, libc::SIGKILL)
            };
        }
        let _ = child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        self.pid_registry.unregister(pid);
        self.status_registry.unregister_session(session_id);
        self.cleanup_session_staging(paths);
    }

    fn cleanup_session_staging(&self, paths: &SessionPaths) {
        self.cleanup_session_staging_with_options(paths, true);
    }

    fn cleanup_session_staging_with_options(&self, paths: &SessionPaths, cleanup_phantom: bool) {
        if self.namespace_mode == NamespaceMode::LinuxKernel {
            if cleanup_phantom && let Some(ref phantom) = paths.session_phantom_dir {
                let _ = self.os_ops.umount(phantom, true, false);
            }
            for dir in [
                &paths.sys_state_dir,
                &paths.inbox_dir,
                &paths.workstation_dir,
            ] {
                let _ = self.os_ops.umount(dir, true, false);
            }
            if cleanup_phantom {
                let _ = fs::remove_dir_all(&paths.root);
            }
        }
    }
}

/// Durably preserves every pending/unreplicated file from an ephemeral phantom
/// tmpfs (full 256 MiB capacity) into `<home_dir>/.local/state/berth-recovery/<sid>/`
/// by reconciling the FINAL post-exit filesystem contents against committed digests.
///
/// Returns `(all_ok, remaining_failed_rel_paths, err_note)`. `all_ok` is `true`
/// ONLY when post-exit reconciliation succeeded AND EVERY dirty file was copied,
/// byte-length verified, and synced (`sync_all` + parent dir `fsync`).
fn preserve_unreplicated_phantom_files(
    phantom_dir: &Path,
    mount_relpath: &str,
    home_dir: &Path,
    session_id: &str,
    committed_digests: &BTreeMap<String, crate::session_sync::CommittedFileDigest>,
    baselines: &BTreeMap<String, PhantomSeedBaseline>,
    supplementary_failed_paths: &BTreeSet<String>,
) -> (bool, BTreeSet<PathBuf>, Option<String>) {
    let targets =
        match crate::session_sync::PhantomSessionReplicator::reconcile_unreplicated_phantom_files(
            phantom_dir,
            mount_relpath,
            committed_digests,
            baselines,
            supplementary_failed_paths,
        ) {
            Ok(t) => t,
            Err(msg) => return (false, BTreeSet::new(), Some(msg)),
        };

    if targets.is_empty() {
        return (true, BTreeSet::new(), None);
    }

    copy_phantom_targets_to_home_recovery(phantom_dir, home_dir, session_id, &targets)
}

fn copy_phantom_targets_to_home_recovery(
    phantom_dir: &Path,
    home_dir: &Path,
    session_id: &str,
    targets: &[PathBuf],
) -> (bool, BTreeSet<PathBuf>, Option<String>) {
    let recovery_root = home_dir
        .join(".local")
        .join("state")
        .join("berth-recovery")
        .join(session_id);
    let mut copied_bytes = 0u64;
    let mut failed_targets = BTreeSet::new();
    let mut first_err: Option<String> = None;

    for rel in targets {
        let src = phantom_dir.join(rel);
        let meta = match fs::symlink_metadata(&src) {
            Ok(m) => m,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("stat '{}': {e}", src.display()));
                }
                failed_targets.insert(rel.clone());
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let dest = recovery_root.join(rel);
        let Some(parent) = dest.parent() else {
            if first_err.is_none() {
                first_err = Some(format!("no parent for '{}'", dest.display()));
            }
            failed_targets.insert(rel.clone());
            continue;
        };
        if let Err(e) = fs::create_dir_all(parent) {
            if first_err.is_none() {
                first_err = Some(format!("create_dir_all '{}': {e}", parent.display()));
            }
            failed_targets.insert(rel.clone());
            continue;
        }
        match fs::copy(&src, &dest) {
            Ok(n) => {
                let synced_file = fs::File::open(&dest).and_then(|f| f.sync_all()).is_ok();
                let synced_dir = fs::File::open(parent).and_then(|d| d.sync_all()).is_ok();
                if synced_file && synced_dir && n == meta.len() {
                    copied_bytes = copied_bytes.saturating_add(n);
                } else {
                    if first_err.is_none() {
                        first_err = Some(format!(
                            "sync/length verification failed for '{}'",
                            dest.display()
                        ));
                    }
                    failed_targets.insert(rel.clone());
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!(
                        "copy '{}' -> '{}': {e}",
                        src.display(),
                        dest.display()
                    ));
                }
                failed_targets.insert(rel.clone());
            }
        }
    }
    let all_ok = failed_targets.is_empty();
    if copied_bytes > 0 {
        warn!(
            session_id = %session_id,
            recovery_dir = %recovery_root.display(),
            copied_bytes,
            all_ok,
            "preserved unreplicated phantom session files into durable recovery directory"
        );
    }
    (all_ok, failed_targets, first_err)
}

impl SessionManager {
    /// Returns `true` if any exited session retains unpreserved files in a
    /// volatile phantom `tmpfs` mount (must block automatic VM shutdown!).
    #[must_use]
    pub fn has_unpreserved_phantoms(&self) -> bool {
        !self
            .shared_phantoms
            .unpreserved
            .lock()
            .expect("unpreserved_phantoms lock")
            .is_empty()
    }

    /// Returns `true` if any active session with an ephemeral phantom mount is
    /// still running or completing its exit drain / recovery barrier (including
    /// across sequential warm-VM host connections).
    #[must_use]
    pub fn has_active_phantom_sessions(&self) -> bool {
        if self
            .shared_phantoms
            .in_flight_recoveries
            .load(Ordering::SeqCst)
            > 0
        {
            return true;
        }
        self.sessions
            .lock()
            .expect("sessions lock")
            .values()
            .any(|ctx| ctx.paths.session_phantom_dir.is_some())
    }

    /// Atomically checks `sessions`, `unpreserved`, and `in_flight_recoveries`
    /// under held locks so a reaper transitioning from active/draining ->
    /// `unpreserved.insert()` -> `in_flight_recoveries -= 1` can NEVER slip
    /// between checks, even across sequential host connections!
    #[must_use]
    pub fn has_active_or_unpreserved_phantoms(&self) -> bool {
        let sessions = self.sessions.lock().expect("sessions lock");
        let unpreserved = self
            .shared_phantoms
            .unpreserved
            .lock()
            .expect("unpreserved_phantoms lock");
        self.shared_phantoms
            .in_flight_recoveries
            .load(Ordering::SeqCst)
            > 0
            || sessions
                .values()
                .any(|ctx| ctx.paths.session_phantom_dir.is_some())
            || !unpreserved.is_empty()
    }

    /// Snapshots all retained unpreserved phantom mounts for emergency recovery.
    #[must_use]
    pub fn snapshot_unpreserved_phantoms(&self) -> Vec<UnpreservedPhantom> {
        self.shared_phantoms
            .unpreserved
            .lock()
            .expect("unpreserved_phantoms lock")
            .values()
            .cloned()
            .collect()
    }

    /// Retries copying retained unpreserved phantom files into durable guest
    /// `/home/dev/.local/state/berth-recovery/<sid>/`. Any session whose files
    /// are now completely preserved is unmounted and removed from the blocklist.
    pub fn retry_preserve_unpreserved_phantoms(&self) {
        let entries = self.snapshot_unpreserved_phantoms();
        for entry in entries {
            let targets: Vec<PathBuf> = if !entry.pending_rel_paths.is_empty() {
                entry.pending_rel_paths.iter().cloned().collect()
            } else {
                match crate::session_sync::PhantomSessionReplicator::reconcile_unreplicated_phantom_files(
                    &entry.phantom_dir,
                    &entry.mount_relpath,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &BTreeSet::new(),
                ) {
                    Ok(t) => t,
                    Err(_) => continue,
                }
            };
            let (all_ok, remaining, _) = copy_phantom_targets_to_home_recovery(
                &entry.phantom_dir,
                &self.home_dir,
                &entry.session_id,
                &targets,
            );
            if all_ok {
                let removed = self
                    .shared_phantoms
                    .unpreserved
                    .lock()
                    .expect("unpreserved_phantoms lock")
                    .remove(&entry.session_id);
                if let Some(removed_entry) = removed {
                    self.cleanup_session_staging_with_options(&removed_entry.paths, true);
                }
            } else if let Some(slot) = self
                .shared_phantoms
                .unpreserved
                .lock()
                .expect("unpreserved_phantoms lock")
                .get_mut(&entry.session_id)
            {
                slot.pending_known = !remaining.is_empty();
                slot.pending_rel_paths = remaining;
            }
        }
    }

    /// Registers a verified complete rescanned pending inventory for an
    /// unpreserved phantom session BEFORE streaming recovery chunks so the
    /// first ACK can NEVER trigger premature cleanup of subsequent files.
    /// If `paths` is empty (verified zero dirty files on clean rescan),
    /// unmounts and releases the entry immediately.
    pub fn set_unpreserved_pending_paths(&self, session_id: &str, paths: BTreeSet<PathBuf>) {
        let mut completed_paths: Option<SessionPaths> = None;
        {
            let mut guard = self
                .shared_phantoms
                .unpreserved
                .lock()
                .expect("unpreserved_phantoms lock");
            if let Some(entry) = guard.get_mut(session_id) {
                entry.pending_rel_paths = paths;
                entry.pending_known = true;
                if entry.pending_rel_paths.is_empty() {
                    completed_paths = Some(entry.paths.clone());
                    guard.remove(session_id);
                }
            }
        }
        if let Some(paths) = completed_paths {
            self.cleanup_session_staging_with_options(&paths, true);
        }
    }

    /// Marks one file in a retained unpreserved phantom as durably recovered by
    /// the host. Cleanup is permitted ONLY when `pending_known == true`, the
    /// exact file was removed from `pending_rel_paths`, and it was the final
    /// remaining pending file!
    pub fn mark_unpreserved_file_recovered(&self, session_id: &str, rel_path: &Path) {
        let mut completed_paths: Option<SessionPaths> = None;
        {
            let mut guard = self
                .shared_phantoms
                .unpreserved
                .lock()
                .expect("unpreserved_phantoms lock");
            if let Some(entry) = guard.get_mut(session_id)
                && entry.pending_known
                && entry.pending_rel_paths.remove(rel_path)
                && entry.pending_rel_paths.is_empty()
            {
                completed_paths = Some(entry.paths.clone());
                guard.remove(session_id);
            }
        }
        if let Some(paths) = completed_paths {
            self.cleanup_session_staging_with_options(&paths, true);
        }
    }
    /// Looks up an active session by ID.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<Arc<SessionContext>> {
        self.sessions
            .lock()
            .expect("sessions lock")
            .get(session_id)
            .cloned()
    }

    /// Returns IDs of all currently active sessions.
    #[must_use]
    pub fn active_session_ids(&self) -> Vec<String> {
        self.sessions
            .lock()
            .expect("sessions lock")
            .keys()
            .cloned()
            .collect()
    }

    /// Grants a workstation/workspace mount for a session by invoking the real
    /// [`MountRunner`], verifying mount readiness, and registering the mount +
    /// owning mount namespace in [`FuseWatchdog`].
    pub fn grant_mount(&self, spec: MountGrantSpec) -> Result<MountedSshfsHandle, SessionError> {
        validate_mount_id(&spec.mount_id)?;
        validate_guest_mount_point(&spec.mount_point)?;
        validate_ssh_mount_credentials(
            &spec.ssh_user,
            &spec.ssh_private_key_openssh,
            &spec.ssh_host_pubkey_openssh,
            &spec.export_name,
        )?;
        let ctx = self
            .get(&spec.session_id)
            .ok_or_else(|| SessionError::UnknownSession(spec.session_id.clone()))?;

        if ctx.get_mounted_handle(&spec.mount_id).is_some() {
            return Err(SessionError::MountRunner(format!(
                "mount_id '{}' is already active on session '{}'",
                spec.mount_id, spec.session_id
            )));
        }

        // Ensure target directory exists inside session staging tree.
        let staged_target = map_guest_mount_to_session_path(&ctx.paths, &spec.mount_point)?;
        fs::create_dir_all(&staged_target).map_err(|source| SessionError::Io {
            path: staged_target.clone(),
            source,
        })?;

        let effective_read_only =
            spec.read_only || (spec.mount_point == GUEST_WORKSPACE_DIR && ctx.read_only_workspace);

        let mount_req = SshfsMountRequest {
            session_id: spec.session_id.clone(),
            mount_id: spec.mount_id.clone(),
            mount_point: PathBuf::from(&spec.mount_point),
            staged_mount_point: staged_target,
            session_root: ctx.paths.root.clone(),
            namespace_pid: ctx.pid,
            export_name: spec.export_name.clone(),
            read_only: effective_read_only,
            ssh_user: spec.ssh_user,
            ssh_private_key_openssh: spec.ssh_private_key_openssh,
            ssh_host_pubkey_openssh: spec.ssh_host_pubkey_openssh,
            remote_host: SESSION_SSHFS_HOST.to_string(),
            remote_port: SESSION_SSHFS_PORT,
            dev_uid: self.dev_uid,
            dev_gid: self.dev_gid,
        };

        let mut handle = self.mount_runner.mount_sshfs(&mount_req)?;
        if handle.conn_id.is_none() {
            handle.conn_id = spec.explicit_conn_id;
        }

        let tracked = match self.fuse_watchdog.register_mount_in_namespace(
            &spec.session_id,
            &spec.mount_id,
            handle.mount_point.clone(),
            handle.conn_id,
            (handle.namespace_pid > 0).then_some(handle.namespace_pid),
            handle.namespace_path.clone(),
        ) {
            Ok(t) => t,
            Err(err) => {
                let _ = self.mount_runner.unmount(&handle);
                return Err(err.into());
            }
        };
        if handle.conn_id.is_none() {
            handle.conn_id = tracked.conn_id;
        }

        if let Err(err) = ctx.record_mount(
            SessionMountMeta {
                mount_id: spec.mount_id.clone(),
                mount_point: spec.mount_point,
                export_name: spec.export_name,
                read_only: effective_read_only,
            },
            handle.clone(),
        ) {
            let _ = self
                .fuse_watchdog
                .revoke_mount(&spec.session_id, &spec.mount_id, true);
            let _ = self.mount_runner.unmount(&handle);
            return Err(err);
        }

        if ctx.workstation_enabled
            && let Err(err) = ctx.write_workstation_ssh_credentials(
                &mount_req.ssh_private_key_openssh,
                &mount_req.ssh_host_pubkey_openssh,
            )
        {
            let _ = self
                .fuse_watchdog
                .revoke_mount(&spec.session_id, &spec.mount_id, true);
            let _ = self.mount_runner.unmount(&handle);
            let _ = ctx.remove_mount(&spec.mount_id);
            return Err(err);
        }

        Ok(handle)
    }

    /// Revokes a mount grant via [`FuseWatchdog`] and cleans up the [`MountRunner`] handle.
    ///
    /// If FUSE abort/detach fails, the mount remains tracked in both
    /// [`FuseWatchdog`] and [`SessionContext`] so retries can finish cleanup.
    pub fn revoke_mount(
        &self,
        session_id: &str,
        mount_id: &str,
        force_abort_fuse: bool,
    ) -> Result<RevokeOutcome, SessionError> {
        let outcome = self
            .fuse_watchdog
            .revoke_mount(session_id, mount_id, force_abort_fuse)?;
        if let Some(ctx) = self.get(session_id) {
            if let Some(handle) = ctx.get_mounted_handle(mount_id) {
                self.mount_runner.unmount(&handle)?;
            }
            ctx.remove_mount(mount_id)?;
            ctx.shred_workstation_identity();
        }
        Ok(outcome)
    }

    /// Executes a real two-phase cache coherence barrier (`PreDrain` / `PostInvalidate`)
    /// through the session's mounted FUSE [`MountRunner`].
    ///
    /// Fails explicitly if the session has no active FUSE mounts or if the FUSE
    /// runner fails to drain/invalidate — NEVER fake-ACKs by `stat()`ing staging dirs.
    pub fn handle_workstation_barrier(
        &self,
        session_id: &str,
        phase: BarrierPhase,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
    ) -> Result<u64, SessionError> {
        let ctx = self
            .get(session_id)
            .ok_or_else(|| SessionError::UnknownSession(session_id.to_string()))?;

        for rel in changed_paths {
            let _ = validate_workflow_rel_path(rel)?;
        }
        if let Some(sub) = overflow_subtree {
            let trimmed = sub.trim_end_matches('/');
            if !trimmed.is_empty() {
                let _ = validate_workflow_rel_path(trimmed)?;
            }
        }

        let handles = ctx.mounted_handles();
        if handles.is_empty() {
            return Err(SessionError::BarrierFailed {
                session_id: session_id.to_string(),
                reason: "no active FUSE mount granted for session".to_string(),
            });
        }

        let mut confirmed_seq = 0u64;
        for handle in &handles {
            let seq = self
                .mount_runner
                .drain_and_invalidate(handle, phase, changed_paths, overflow_subtree)
                .map_err(|err| SessionError::BarrierFailed {
                    session_id: session_id.to_string(),
                    reason: format!("mount '{}' ({phase:?}) failed: {err}", handle.mount_id),
                })?;
            confirmed_seq = confirmed_seq.max(seq);
        }

        if phase == BarrierPhase::PreDrain {
            let _ = ctx.publish_workstation_state();
        }

        Ok(ctx.advance_barrier_seq(confirmed_seq))
    }

    /// Cancels an active session: sends `SIGTERM`, aborts its FUSE mounts,
    /// releases any pending start gate so the child can never hang, and
    /// schedules `SIGKILL` escalation if it does not exit promptly.
    pub fn cancel_session(&self, session_id: &str) -> Result<(), SessionError> {
        let ctx = self
            .get(session_id)
            .ok_or_else(|| SessionError::UnknownSession(session_id.to_string()))?;
        ctx.signal_cancel_waiters();
        let _ = ctx.send_signal(libc::SIGTERM);
        ctx.abort_start_gate();
        let _ = self.fuse_watchdog.abort_session_mounts(session_id);

        let ctx_kill = Arc::clone(&ctx);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if !*ctx_kill.exited.lock().expect("exited lock") {
                let _ = ctx_kill.send_signal(libc::SIGKILL);
            }
        });
        Ok(())
    }

    /// Drains all active sessions during graceful shutdown up to `grace_ms`,
    /// escalating remaining processes to `SIGKILL`.
    pub async fn drain_all_sessions(&self, grace_ms: u64) -> usize {
        let active: Vec<Arc<SessionContext>> = self
            .sessions
            .lock()
            .expect("sessions lock")
            .values()
            .cloned()
            .collect();
        let initial_count = active.len();
        if initial_count == 0 {
            return 0;
        }

        for ctx in &active {
            ctx.signal_cancel_waiters();
            let _ = ctx.send_signal(libc::SIGTERM);
            ctx.abort_start_gate();
        }

        let deadline = tokio::time::Instant::now() + Duration::from_millis(grace_ms.min(30_000));
        while tokio::time::Instant::now() < deadline {
            if self.sessions.lock().expect("sessions lock").is_empty() {
                return initial_count;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let remaining: Vec<Arc<SessionContext>> = self
            .sessions
            .lock()
            .expect("sessions lock")
            .values()
            .cloned()
            .collect();
        for ctx in remaining {
            let _ = ctx.send_signal(libc::SIGKILL);
            ctx.mark_exited();
        }
        // Brief pause for child reapers to finalize.
        for _ in 0..10 {
            if self.sessions.lock().expect("sessions lock").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        initial_count
    }

    fn prepare_session_dirs(
        &self,
        session_id: &str,
        ephemeral_mount_relpath: Option<&'static str>,
    ) -> Result<SessionPaths, SessionError> {
        let root = self.sessions_base_dir.join(session_id);
        let sys_state_dir = root.join("sys-state");
        let inbox_dir = root.join("inbox");
        let workspace_dir = root.join("workspace");
        let workstation_dir = root.join("workstation");
        let workflow_dir = sys_state_dir.join("workflow");
        let session_phantom_dir = ephemeral_mount_relpath.map(|_| root.join("session-phantom"));

        for (dir, mode) in [
            (&root, 0o700),
            (&sys_state_dir, 0o755),
            (&inbox_dir, 0o755),
            (&workspace_dir, 0o755),
            (&workstation_dir, 0o755),
        ] {
            fs::create_dir_all(dir).map_err(|source| SessionError::Io {
                path: dir.clone(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(mode)).map_err(|source| {
                    SessionError::Io {
                        path: dir.clone(),
                        source,
                    }
                })?;
            }
            #[cfg(not(unix))]
            let _ = mode;
        }
        if let Some(ref phantom_dir) = session_phantom_dir {
            fs::create_dir_all(phantom_dir).map_err(|source| SessionError::Io {
                path: phantom_dir.clone(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(phantom_dir, fs::Permissions::from_mode(0o700)).map_err(
                    |source| SessionError::Io {
                        path: phantom_dir.clone(),
                        source,
                    },
                )?;
            }
        }

        // RAII guard ensures any partial tmpfs mounts or staging directories are
        // unmounted and removed if subdirectory creation, chmod, or chown fails.
        struct StagingCleanupGuard<'a> {
            os_ops: &'a dyn GuestOsOps,
            root: &'a Path,
            mounted: Vec<&'a Path>,
            armed: bool,
        }
        impl Drop for StagingCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    for prev in self.mounted.iter().rev() {
                        let _ = self.os_ops.umount(prev, true, false);
                    }
                    let _ = fs::remove_dir_all(self.root);
                }
            }
        }
        let mut cleanup_guard = StagingCleanupGuard {
            os_ops: self.os_ops.as_ref(),
            root: &root,
            mounted: Vec::new(),
            armed: self.namespace_mode == NamespaceMode::LinuxKernel,
        };

        // In LinuxKernel mode, mount dedicated bounded per-session tmpfs instances
        // on `sys-state`, `inbox`, `workstation`, and optional `session-phantom`
        // BEFORE creating subdirectories or setting ownership.
        if self.namespace_mode == NamespaceMode::LinuxKernel {
            let mounts: [(&Path, &str); 3] = [
                // Bounded to accommodate two atomic generations of up to 256 workflow
                // asset files plus subdirectories, metadata, and temp staging files.
                (sys_state_dir.as_path(), "mode=0755,size=16M,nr_inodes=2048"),
                (inbox_dir.as_path(), "mode=0755,size=64M,nr_inodes=1024"),
                (workstation_dir.as_path(), "mode=0755,size=1M,nr_inodes=128"),
            ];
            for (target, opts) in mounts {
                self.os_ops.mount(&MountSpec {
                    source: "tmpfs".to_string(),
                    target: target.to_path_buf(),
                    fstype: Some("tmpfs".to_string()),
                    flags: MountFlags::NOSUID | MountFlags::NODEV,
                    options: Some(opts.to_string()),
                })?;
                cleanup_guard.mounted.push(target);
            }
            if let (Some(phantom_dir), Some(mount_rel)) =
                (session_phantom_dir.as_ref(), ephemeral_mount_relpath)
            {
                self.os_ops.mount(&MountSpec {
                    source: "tmpfs".to_string(),
                    target: phantom_dir.clone(),
                    fstype: Some("tmpfs".to_string()),
                    flags: MountFlags::NOSUID | MountFlags::NODEV,
                    options: Some("mode=0700,size=256M,nr_inodes=4096".to_string()),
                })?;
                cleanup_guard.mounted.push(phantom_dir.as_path());
                self.os_ops.chown(phantom_dir, self.dev_uid, self.dev_gid)?;
                // Ensure the mountpoint directory exists under `home_dir` without
                // touching any legacy files underneath it.
                create_dirs_owned(
                    &self.home_dir,
                    Path::new(mount_rel),
                    self.namespace_mode,
                    self.dev_uid,
                    self.dev_gid,
                    self.os_ops.as_ref(),
                )?;
            }
        }

        fs::create_dir_all(&workflow_dir).map_err(|source| SessionError::Io {
            path: workflow_dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&workflow_dir, fs::Permissions::from_mode(0o755)).map_err(
                |source| SessionError::Io {
                    path: workflow_dir.clone(),
                    source,
                },
            )?;
        }

        // In LinuxKernel mode, enforce root:root ownership on sys-state so `dev`
        // user cannot unlink or replace `quota.json` / `workstation.json`.
        if self.namespace_mode == NamespaceMode::LinuxKernel {
            self.os_ops.chown(&sys_state_dir, 0, 0)?;
            self.os_ops.chown(&workflow_dir, 0, 0)?;
            self.os_ops.chown(&inbox_dir, self.dev_uid, self.dev_gid)?;
        }

        cleanup_guard.armed = false;
        drop(cleanup_guard);

        Ok(SessionPaths {
            root,
            sys_state_dir,
            inbox_dir,
            workspace_dir,
            workstation_dir,
            workflow_dir,
            session_phantom_dir,
            session_phantom_mount_relpath: ephemeral_mount_relpath.map(str::to_string),
        })
    }

    fn record_simulated_namespace_mounts(
        &self,
        paths: &SessionPaths,
        read_only_workspace: bool,
    ) -> Result<(), SessionError> {
        self.os_ops.mount(&MountSpec {
            source: paths.sys_state_dir.display().to_string(),
            target: PathBuf::from(GUEST_SYS_STATE_DIR),
            fstype: None,
            flags: MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
            options: None,
        })?;
        self.os_ops.mount(&MountSpec {
            source: paths.inbox_dir.display().to_string(),
            target: PathBuf::from(GUEST_INBOX_DIR),
            fstype: None,
            flags: MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV,
            options: None,
        })?;
        let mut ws_flags = MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV;
        if read_only_workspace {
            ws_flags |= MountFlags::RDONLY;
        }
        self.os_ops.mount(&MountSpec {
            source: paths.workspace_dir.display().to_string(),
            target: PathBuf::from(GUEST_WORKSPACE_DIR),
            fstype: None,
            flags: ws_flags,
            options: None,
        })?;
        self.os_ops.mount(&MountSpec {
            source: paths.workstation_dir.display().to_string(),
            target: PathBuf::from(GUEST_WORKSTATION_MNT_DIR),
            fstype: None,
            flags: MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV,
            options: None,
        })?;
        if let (Some(phantom_dir), Some(mount_rel)) = (
            paths.session_phantom_dir.as_ref(),
            paths.session_phantom_mount_relpath.as_deref(),
        ) {
            self.os_ops.mount(&MountSpec {
                source: phantom_dir.display().to_string(),
                target: PathBuf::from(GUEST_HOME_DIR).join(mount_rel),
                fstype: None,
                flags: MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV,
                options: None,
            })?;
        }
        Ok(())
    }

    fn resolve_spawn_cwd(
        &self,
        paths: &SessionPaths,
        guest_cwd: &str,
    ) -> Result<PathBuf, SessionError> {
        if contains_forbidden_guest_brand(guest_cwd) {
            return Err(SessionError::InvalidGuestPath {
                path: guest_cwd.to_string(),
                reason: "path violates guest neutrality invariant".to_string(),
            });
        }
        if self.namespace_mode == NamespaceMode::LinuxKernel {
            let p = PathBuf::from(guest_cwd);
            if p.is_absolute() {
                return Ok(p);
            }
            return Ok(PathBuf::from(GUEST_WORKSPACE_DIR));
        }

        // Simulated mode: map neutral guest paths into this session's staging tree.
        if guest_cwd == GUEST_WORKSPACE_DIR || guest_cwd.starts_with("/workspace/") {
            let suffix = guest_cwd
                .strip_prefix(GUEST_WORKSPACE_DIR)
                .unwrap_or("")
                .trim_start_matches('/');
            let dir = if suffix.is_empty() {
                paths.workspace_dir.clone()
            } else {
                let rel = validate_workflow_rel_path(suffix)?;
                paths.workspace_dir.join(rel)
            };
            fs::create_dir_all(&dir).map_err(|source| SessionError::Io {
                path: dir.clone(),
                source,
            })?;
            return Ok(dir);
        }

        Ok(paths.workspace_dir.clone())
    }
}

fn decode_exit_status(st: std::process::ExitStatus) -> (i32, Option<i32>) {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        let sig = st.signal();
        let code = st.code().unwrap_or_else(|| sig.map_or(1, |s| 128 + s));
        (code, sig)
    }
    #[cfg(not(unix))]
    {
        (st.code().unwrap_or(1), None)
    }
}

fn validate_mount_id(mount_id: &str) -> Result<(), SessionError> {
    if mount_id.is_empty()
        || mount_id.len() > 128
        || mount_id == "."
        || mount_id == ".."
        || !mount_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SessionError::MountRunner(format!(
            "invalid mount_id '{mount_id}'"
        )));
    }
    Ok(())
}

fn validate_ssh_mount_credentials(
    ssh_user: &str,
    ssh_private_key_openssh: &str,
    ssh_host_pubkey_openssh: &str,
    export_name: &str,
) -> Result<(), SessionError> {
    if ssh_user.is_empty()
        || ssh_user.len() > 64
        || ssh_user
            .bytes()
            .any(|b| matches!(b, b'@' | b':' | b'/' | b'\\' | 0 | b'\r' | b'\n' | b' '))
    {
        return Err(SessionError::MountRunner(format!(
            "invalid ssh_user '{ssh_user}'"
        )));
    }
    if export_name.is_empty()
        || export_name.contains('\0')
        || export_name.contains('\n')
        || export_name.contains('\r')
        || export_name.split('/').any(|seg| seg == "..")
    {
        return Err(SessionError::MountRunner(format!(
            "invalid export_name '{export_name}'"
        )));
    }
    if ssh_private_key_openssh.trim().is_empty() || ssh_private_key_openssh.contains('\0') {
        return Err(SessionError::MountRunner(
            "missing or invalid ssh_private_key_openssh".to_string(),
        ));
    }
    if ssh_host_pubkey_openssh.trim().is_empty() || ssh_host_pubkey_openssh.contains('\0') {
        return Err(SessionError::MountRunner(
            "missing or invalid ssh_host_pubkey_openssh".to_string(),
        ));
    }
    Ok(())
}

/// Validates that a `session_id` is safe as a single directory component and
/// contains no path traversal or forbidden brand identifiers.
pub fn validate_session_id(session_id: &str) -> Result<(), SessionError> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err(SessionError::InvalidSessionId(session_id.to_string()));
    }
    if session_id == "." || session_id == ".." {
        return Err(SessionError::InvalidSessionId(session_id.to_string()));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SessionError::InvalidSessionId(session_id.to_string()));
    }
    Ok(())
}

#[cfg(any(test, all(target_os = "linux", target_env = "musl")))]
fn normalize_glibc_locale_name(locale: &str) -> String {
    let (without_mod, modifier) = match locale.split_once('@') {
        Some((prefix, m)) => (prefix, Some(m)),
        None => (locale, None),
    };
    let mut normalized = match without_mod.split_once('.') {
        Some((lang, codeset)) => {
            let clean_codeset: String = codeset
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            format!("{lang}.{clean_codeset}")
        }
        None => without_mod.to_string(),
    };
    if let Some(m) = modifier {
        normalized.push('@');
        normalized.push_str(m);
    }
    normalized
}

#[cfg(any(test, all(target_os = "linux", target_env = "musl")))]
fn check_glibc_locale_in_dir(locale_dir: &Path, locale: &str) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};

    if locale.is_empty()
        || locale.trim().is_empty()
        || locale.contains('\0')
        || locale.contains('/')
        || locale.contains('\\')
        || locale == "."
        || locale == ".."
    {
        return false;
    }

    let normalized = normalize_glibc_locale_name(locale);
    if locale_dir.join(locale).join("LC_CTYPE").is_file()
        || (normalized != locale && locale_dir.join(&normalized).join("LC_CTYPE").is_file())
    {
        return true;
    }

    // Parse glibc's `/usr/lib/locale/locale-archive` (locarchive.h) directly
    // with zero subprocesses when running as a static musl binary inside a
    // glibc-based Linux guest rootfs.
    let archive_path = locale_dir.join("locale-archive");
    let Ok(mut file) = fs::File::open(&archive_path) else {
        return false;
    };
    let mut hdr_bytes = [0u8; 56];
    if file.read_exact(&mut hdr_bytes).is_err() {
        return false;
    }
    let read_u32 = |off: usize| -> u32 {
        u32::from_ne_bytes([
            hdr_bytes[off],
            hdr_bytes[off + 1],
            hdr_bytes[off + 2],
            hdr_bytes[off + 3],
        ])
    };
    const LOCALE_ARCHIVE_MAGIC: u32 = 0xde02_0109;
    if read_u32(0) != LOCALE_ARCHIVE_MAGIC {
        return false;
    }
    let namehash_offset = u64::from(read_u32(8));
    let namehash_size = read_u32(16) as usize;
    let string_offset = u64::from(read_u32(20));
    let string_used = read_u32(24) as usize;

    const MAX_NAMEHASH_ENTRIES: usize = 1_000_000;
    const MAX_STRING_TABLE_BYTES: usize = 16 * 1024 * 1024;
    if namehash_size == 0
        || namehash_size > MAX_NAMEHASH_ENTRIES
        || string_used == 0
        || string_used > MAX_STRING_TABLE_BYTES
    {
        return false;
    }

    let Some(namehash_bytes_len) = namehash_size.checked_mul(12) else {
        return false;
    };
    let mut namehash_buf = vec![0u8; namehash_bytes_len];
    if file.seek(SeekFrom::Start(namehash_offset)).is_err()
        || file.read_exact(&mut namehash_buf).is_err()
    {
        return false;
    }

    let mut string_buf = vec![0u8; string_used];
    if file.seek(SeekFrom::Start(string_offset)).is_err()
        || file.read_exact(&mut string_buf).is_err()
    {
        return false;
    }

    let target_exact = locale.as_bytes();
    let target_norm = normalized.as_bytes();
    for slot in namehash_buf.as_chunks::<12>().0 {
        let name_offset = u64::from(u32::from_ne_bytes([slot[4], slot[5], slot[6], slot[7]]));
        let locrec_offset = u32::from_ne_bytes([slot[8], slot[9], slot[10], slot[11]]);
        if locrec_offset == 0 || name_offset < string_offset {
            continue;
        }
        let rel = (name_offset - string_offset) as usize;
        if rel >= string_buf.len() {
            continue;
        }
        let tail = &string_buf[rel..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let entry_name = &tail[..end];
        if entry_name == target_exact || entry_name == target_norm {
            return true;
        }
    }

    false
}

/// Returns `true` when `locale` is installed and usable in the guest environment
/// without spawning any subprocesses.
///
/// On glibc/BSD/macOS Unix targets this queries `libc::newlocale(LC_ALL_MASK, ...)`.
/// On static Linux musl builds (where musl's `newlocale` accepts arbitrary
/// nonexistent names while guest child processes dynamically link glibc),
/// POSIX built-ins (`C`, `POSIX`, `C.UTF-8`, `C.utf8`) are checked via `newlocale`
/// and all other locales are verified directly against `/usr/lib/locale` and
/// `/usr/lib/locale/locale-archive`.
#[must_use]
pub fn is_locale_available(locale: &str) -> bool {
    if locale.is_empty() || locale.trim().is_empty() || locale.contains('\0') {
        return false;
    }

    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        if matches!(locale, "C" | "POSIX" | "C.UTF-8" | "C.utf8") {
            return true;
        }
        check_glibc_locale_in_dir(Path::new("/usr/lib/locale"), locale)
    }

    #[cfg(all(unix, not(all(target_os = "linux", target_env = "musl"))))]
    {
        pty_unix::is_locale_available_libc(locale)
    }

    #[cfg(not(unix))]
    {
        matches!(locale, "C" | "POSIX" | "C.UTF-8" | "C.utf8")
    }
}

/// Validates an IANA timezone identifier (e.g. `Asia/Singapore`, `UTC`,
/// `America/Argentina/Buenos_Aires`, `Etc/GMT+8`), rejecting traversal,
/// whitespace, NUL, non-IANA characters, or forbidden guest brand terms.
pub fn validate_iana_timezone(tz: &str) -> Result<(), SessionError> {
    if tz.is_empty()
        || tz.len() > 128
        || tz.starts_with('/')
        || tz.ends_with('/')
        || tz.contains("//")
        || tz.contains('\0')
        || tz.chars().any(char::is_whitespace)
        || contains_forbidden_guest_brand(tz)
    {
        return Err(SessionError::RegionalConfig(format!(
            "invalid IANA timezone '{tz}'"
        )));
    }
    if !tz
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/' | b'.'))
    {
        return Err(SessionError::RegionalConfig(format!(
            "IANA timezone '{tz}' contains disallowed characters"
        )));
    }
    for segment in tz.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SessionError::RegionalConfig(format!(
                "invalid IANA timezone segment in '{tz}'"
            )));
        }
    }
    Ok(())
}

/// Validates a POSIX/glibc locale identifier (e.g. `en_SG.UTF-8`, `C.UTF-8`,
/// `sr_RS.UTF-8@latin`), rejecting control chars, `=`, path separators, or
/// forbidden guest brand terms.
pub fn validate_locale_name(locale: &str) -> Result<(), SessionError> {
    if locale.is_empty()
        || locale.len() > 128
        || locale == "."
        || locale == ".."
        || locale.contains('\0')
        || locale.contains('\n')
        || locale.contains('\r')
        || locale.contains('=')
        || locale.contains('/')
        || locale.contains('\\')
        || locale.chars().any(char::is_whitespace)
        || contains_forbidden_guest_brand(locale)
        || !locale
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@'))
    {
        return Err(SessionError::RegionalConfig(format!(
            "invalid locale identifier '{locale}'"
        )));
    }
    Ok(())
}

fn verify_zoneinfo_entry(root_dir: &Path, tz: &str) -> Result<bool, SessionError> {
    let zoneinfo_dir = root_dir.join("usr/share/zoneinfo");
    let Ok(canon_root) = fs::canonicalize(&zoneinfo_dir) else {
        return Ok(false);
    };
    let candidate = zoneinfo_dir.join(tz);
    if fs::symlink_metadata(&candidate).is_err() {
        return Ok(false);
    }
    let Ok(canon_target) = fs::canonicalize(&candidate) else {
        return Ok(false);
    };
    if !canon_target.starts_with(&canon_root) {
        return Err(SessionError::RegionalConfig(format!(
            "timezone '{tz}' symlink escapes zoneinfo root"
        )));
    }
    Ok(canon_target.is_file())
}

fn atomic_write_regional_file(path: &Path, content: &[u8]) -> Result<(), SessionError> {
    let parent = path.parent().ok_or_else(|| {
        SessionError::RegionalConfig(format!("missing parent dir for {}", path.display()))
    })?;
    fs::create_dir_all(parent).map_err(|source| SessionError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SessionError::RegionalConfig(format!("invalid path {}", path.display())))?;
    let _ = atomic_write_session_file(parent, filename, content, 0o644, None)?;
    Ok(())
}

fn atomic_replace_symlink(target: &Path, link_path: &Path) -> Result<(), SessionError> {
    let parent = link_path.parent().ok_or_else(|| {
        SessionError::RegionalConfig(format!("missing parent dir for {}", link_path.display()))
    })?;
    fs::create_dir_all(parent).map_err(|source| SessionError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    {
        let seq = CREDENTIAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let filename = link_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("localtime");
        let tmp_link = parent.join(format!(".{filename}.tmp.{}.{seq}", std::process::id()));
        let _ = fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(target, &tmp_link).map_err(|source| SessionError::Io {
            path: tmp_link.clone(),
            source,
        })?;
        if let Err(source) = fs::rename(&tmp_link, link_path) {
            let _ = fs::remove_file(&tmp_link);
            return Err(SessionError::Io {
                path: link_path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (target, link_path);
        Ok(())
    }
}

fn is_read_only_fs_error(err: &SessionError) -> bool {
    matches!(
        err,
        SessionError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::ReadOnlyFilesystem
                || source.raw_os_error() == Some(30)
    )
}

fn handle_regional_etc_write_error(
    root_dir: &Path,
    strict_region: bool,
    err: SessionError,
) -> Result<bool, SessionError> {
    if is_read_only_fs_error(&err) {
        if strict_region {
            return Err(SessionError::RegionalConfig(
                "read-only rootfs cannot apply regional /etc config; update VM base image to writable ext4".to_string(),
            ));
        }
        warn!(
            root = %root_dir.display(),
            error = %err,
            "read-only rootfs prevented regional /etc sync; continuing in non-strict mode"
        );
        return Ok(true);
    }
    Err(err)
}

/// Synchronizes `/etc/localtime`, `/etc/timezone`, `/etc/default/locale`, and
/// `/etc/locale.conf` directly onto the disposable writable `ext4 rw` guest
/// rootfs rooted at `root_dir` (avoiding overlayfs mountinfo leakage).
///
/// Validates ALL requested regional inputs before mutating any file under
/// `/etc` so strict validation failures leave `/etc` completely untouched.
pub fn apply_guest_regional_system_config(
    root_dir: &Path,
    timezone: Option<&str>,
    locale: Option<&str>,
    strict_region: bool,
    locale_available: impl Fn(&str) -> bool,
) -> Result<AppliedRegionalConfig, SessionError> {
    // Phase 1: Validate BOTH timezone and locale up front before touching `/etc`.
    let planned_tz = if let Some(tz) = timezone {
        validate_iana_timezone(tz)?;
        if verify_zoneinfo_entry(root_dir, tz)? {
            Some(tz.to_string())
        } else if strict_region {
            return Err(SessionError::RegionalConfig(format!(
                "requested timezone '{tz}' not found under {}/usr/share/zoneinfo",
                root_dir.display()
            )));
        } else {
            warn!(
                timezone = %tz,
                root = %root_dir.display(),
                "requested guest timezone missing from zoneinfo; leaving /etc/localtime unchanged"
            );
            None
        }
    } else {
        None
    };

    let planned_locale = if let Some(loc) = locale {
        validate_locale_name(loc)?;
        if locale_available(loc) {
            Some(loc.to_string())
        } else if strict_region {
            return Err(SessionError::RegionalConfig(format!(
                "requested locale '{loc}' is not installed in guest image"
            )));
        } else {
            warn!(
                requested_locale = %loc,
                "requested guest locale unavailable; falling back to C.UTF-8"
            );
            Some("C.UTF-8".to_string())
        }
    } else {
        None
    };

    // Phase 2: Snapshot prior `/etc` regional files and publish transactionally
    // so strict failure on any step restores previous files cleanly.
    enum SavedRegionalEntry {
        Missing,
        Symlink(PathBuf),
        File(Vec<u8>),
    }
    let snapshot_entry = |path: &Path| -> SavedRegionalEntry {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => fs::read_link(path)
                .map(SavedRegionalEntry::Symlink)
                .unwrap_or(SavedRegionalEntry::Missing),
            Ok(meta) if meta.is_file() => fs::read(path)
                .map(SavedRegionalEntry::File)
                .unwrap_or(SavedRegionalEntry::Missing),
            _ => SavedRegionalEntry::Missing,
        }
    };
    let restore_entry = |path: &Path, saved: &SavedRegionalEntry| match saved {
        SavedRegionalEntry::Missing => {
            let _ = fs::remove_file(path);
        }
        SavedRegionalEntry::Symlink(target) => {
            let _ = atomic_replace_symlink(target, path);
        }
        SavedRegionalEntry::File(bytes) => {
            let _ = atomic_write_regional_file(path, bytes);
        }
    };

    let mut applied = AppliedRegionalConfig::default();
    let etc_dir = root_dir.join("etc");
    let localtime_path = etc_dir.join("localtime");
    let timezone_path = etc_dir.join("timezone");
    let default_locale_path = etc_dir.join("default/locale");
    let locale_conf_path = etc_dir.join("locale.conf");
    let prev_localtime = snapshot_entry(&localtime_path);
    let prev_timezone = snapshot_entry(&timezone_path);
    let prev_default_locale = snapshot_entry(&default_locale_path);
    let prev_locale_conf = snapshot_entry(&locale_conf_path);
    let restore_all = || {
        restore_entry(&localtime_path, &prev_localtime);
        restore_entry(&timezone_path, &prev_timezone);
        restore_entry(&default_locale_path, &prev_default_locale);
        restore_entry(&locale_conf_path, &prev_locale_conf);
    };

    if let Some(tz) = planned_tz {
        let tz_write: Result<(), SessionError> = (|| {
            let rel_target = PathBuf::from(format!("../usr/share/zoneinfo/{tz}"));
            atomic_replace_symlink(&rel_target, &localtime_path)?;
            atomic_write_regional_file(&timezone_path, format!("{tz}\n").as_bytes())?;
            Ok(())
        })();
        match tz_write {
            Ok(()) => applied.timezone = Some(tz),
            Err(err) => {
                restore_all();
                if handle_regional_etc_write_error(root_dir, strict_region, err)? {
                    return Ok(AppliedRegionalConfig::default());
                }
            }
        }
    }

    if let Some(effective) = planned_locale {
        let loc_write: Result<(), SessionError> = (|| {
            let default_locale_body =
                format!("LANG={effective}\nLC_ALL={effective}\nLC_TIME={effective}\n");
            atomic_write_regional_file(&default_locale_path, default_locale_body.as_bytes())?;
            atomic_write_regional_file(
                &locale_conf_path,
                format!("LANG={effective}\n").as_bytes(),
            )?;
            Ok(())
        })();
        match loc_write {
            Ok(()) => applied.locale = Some(effective),
            Err(err) => {
                restore_all();
                if handle_regional_etc_write_error(root_dir, strict_region, err)? {
                    return Ok(AppliedRegionalConfig::default());
                }
            }
        }
    }

    Ok(applied)
}

fn validate_simulated_regional_config(
    session_root: &Path,
    timezone: Option<&str>,
    locale: Option<&str>,
    strict_region: bool,
    locale_available: impl Fn(&str) -> bool,
) -> Result<AppliedRegionalConfig, SessionError> {
    if session_root.join("usr/share/zoneinfo").is_dir() {
        return apply_guest_regional_system_config(
            session_root,
            timezone,
            locale,
            strict_region,
            locale_available,
        );
    }

    let mut applied = AppliedRegionalConfig::default();
    if let Some(tz) = timezone {
        validate_iana_timezone(tz)?;
        let host_has_zone = verify_zoneinfo_entry(Path::new("/"), tz)?;
        if host_has_zone {
            applied.timezone = Some(tz.to_string());
        } else if strict_region {
            return Err(SessionError::RegionalConfig(format!(
                "requested timezone '{tz}' not found in zoneinfo"
            )));
        } else {
            warn!(timezone = %tz, "simulated session: requested timezone unavailable");
        }
    }

    if let Some(loc) = locale {
        validate_locale_name(loc)?;
        if locale_available(loc) {
            applied.locale = Some(loc.to_string());
        } else if strict_region {
            return Err(SessionError::RegionalConfig(format!(
                "requested locale '{loc}' is not installed"
            )));
        } else {
            warn!(
                requested_locale = %loc,
                "simulated session: requested locale unavailable; falling back to C.UTF-8"
            );
            applied.locale = Some("C.UTF-8".to_string());
        }
    }

    Ok(applied)
}

/// Filters and constructs a strictly neutral environment for the guest child.
///
/// Any key containing `"berth"` (case-insensitive) or `"session_token"` is
/// unconditionally stripped so no product branding or supervisor secret ever
/// enters the guest process environment. Requested `LANG` and `LC_*` locale
/// variables are validated against installed guest locales (falling back to
/// `LANG=C.UTF-8` and omitting unavailable `LC_*` variables) while preserving
/// `TZ` untouched.
#[must_use]
pub fn sanitize_guest_env(
    requested: &BTreeMap<String, String>,
    term: &str,
    home_dir: &str,
) -> BTreeMap<String, String> {
    sanitize_guest_env_with_region(requested, term, home_dir, None, None)
}

/// Same as [`sanitize_guest_env`], additionally applying validated effective
/// session `timezone` (`TZ`) and `effective_locale` (`LANG`, `LC_ALL`, `LC_TIME`).
#[must_use]
pub fn sanitize_guest_env_with_region(
    requested: &BTreeMap<String, String>,
    term: &str,
    home_dir: &str,
    effective_timezone: Option<&str>,
    effective_locale: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HOME".to_string(), home_dir.to_string());
    env.insert(
        "PATH".to_string(),
        "/opt/tools/bin:/usr/local/bin:/usr/bin:/bin".to_string(),
    );
    env.insert(
        "TERM".to_string(),
        if term.trim().is_empty() {
            "xterm-256color".to_string()
        } else {
            term.to_string()
        },
    );
    env.insert("LANG".to_string(), "C.UTF-8".to_string());

    for (k, v) in requested {
        if k.is_empty()
            || k.contains('=')
            || k.contains('\0')
            || v.contains('\0')
            || contains_forbidden_guest_brand(k)
            || k.eq_ignore_ascii_case("SESSION_TOKEN")
        {
            continue;
        }
        if k == "LANG" {
            if is_locale_available(v) {
                env.insert(k.clone(), v.clone());
            }
            continue;
        }
        if k.starts_with("LC_") {
            if is_locale_available(v) {
                env.insert(k.clone(), v.clone());
            }
            continue;
        }
        env.insert(k.clone(), v.clone());
    }

    if let Some(tz) = effective_timezone
        && validate_iana_timezone(tz).is_ok()
    {
        env.insert("TZ".to_string(), tz.to_string());
    }
    if let Some(loc) = effective_locale
        && validate_locale_name(loc).is_ok()
    {
        env.insert("LANG".to_string(), loc.to_string());
        env.insert("LC_ALL".to_string(), loc.to_string());
        env.insert("LC_TIME".to_string(), loc.to_string());
    }
    env
}

/// Validates an inbox attachment filename (single safe basename, no traversal).
pub fn validate_inbox_filename(filename: &str) -> Result<(), SessionError> {
    if filename.is_empty()
        || filename.len() > 255
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(SessionError::InvalidInboxAttachment {
            filename: filename.to_string(),
            reason: "invalid filename (must be a single safe basename)".to_string(),
        });
    }
    Ok(())
}

/// Validates a guest mount point is strictly neutral and under `/workspace` or
/// `/mnt/workstation/<alias>`.
pub fn validate_guest_mount_point(mount_point: &str) -> Result<(), SessionError> {
    if contains_forbidden_guest_brand(mount_point) {
        return Err(SessionError::InvalidGuestPath {
            path: mount_point.to_string(),
            reason: "mount point violates guest neutrality invariant".to_string(),
        });
    }
    if mount_point == GUEST_WORKSPACE_DIR {
        return Ok(());
    }
    if let Some(alias) = mount_point.strip_prefix("/mnt/workstation/")
        && !alias.is_empty()
        && !alias.contains('/')
        && !alias.contains('\\')
        && !alias.contains('\0')
        && alias != "."
        && alias != ".."
    {
        return Ok(());
    }
    Err(SessionError::InvalidGuestPath {
        path: mount_point.to_string(),
        reason: "mount point must be /workspace or /mnt/workstation/<alias>".to_string(),
    })
}

fn map_guest_mount_to_session_path(
    paths: &SessionPaths,
    mount_point: &str,
) -> Result<PathBuf, SessionError> {
    if mount_point == GUEST_WORKSPACE_DIR {
        return Ok(paths.workspace_dir.clone());
    }
    if let Some(alias) = mount_point.strip_prefix("/mnt/workstation/") {
        return Ok(paths.workstation_dir.join(alias));
    }
    Err(SessionError::InvalidGuestPath {
        path: mount_point.to_string(),
        reason: "unsupported mount point".to_string(),
    })
}

/// Validates a relative path for `WorkflowAssetSync` and workstation barriers.
pub fn validate_workflow_rel_path(rel_path: &str) -> Result<PathBuf, SessionError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.starts_with('/')
    {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: rel_path.to_string(),
            reason: "path must be a clean relative POSIX path".to_string(),
        });
    }

    let mut clean = PathBuf::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: "path contains traversal or empty/dot component".to_string(),
            });
        }
        clean.push(seg);
    }

    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: "path contains non-normal component".to_string(),
            });
        }
    }
    Ok(clean)
}

/// Returns `true` if `rel_path` matches any forbidden credential filename,
/// sensitive extension, or credential directory segment.
#[must_use]
pub fn is_forbidden_credential_path(rel_path: &Path) -> bool {
    const FORBIDDEN_DIRS: &[&str] = &[
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".password-store",
    ];
    const FORBIDDEN_FILENAMES: &[&str] = &[
        ".env",
        "credentials",
        "credentials.json",
        ".credentials.json",
        "credentials.yaml",
        "credentials.yml",
        "credentials.toml",
        "auth.json",
        "oauth.json",
        "token",
        "token.json",
        "tokens.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.toml",
        "secret.txt",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".dockercfg",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "kubeconfig",
        "cookies.txt",
        "cookies.sqlite",
        "vault.key",
        "master.key",
        "private.key",
        "privkey.pem",
        "service-account.json",
        "gcloud_credentials.json",
        "aws_credentials",
    ];
    const FORBIDDEN_EXTS: &[&str] = &[
        "pem",
        "key",
        "p12",
        "pfx",
        "jks",
        "keystore",
        "kdbx",
        "ppk",
        "age",
        "gpg",
        "asc",
        "secret",
        "token",
        "cred",
        "credentials",
        "env",
    ];

    for comp in rel_path.components() {
        let Component::Normal(os) = comp else {
            return true;
        };
        let lower = os.to_string_lossy().to_ascii_lowercase();
        if FORBIDDEN_DIRS.contains(&lower.as_str()) {
            return true;
        }
    }

    let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();

    if FORBIDDEN_FILENAMES.contains(&lower.as_str())
        || lower.starts_with(".env.")
        || lower.ends_with(".env")
        || lower.starts_with("id_rsa.")
        || lower.starts_with("id_ed25519.")
        || lower.contains("credentials")
        || lower.contains("secret")
    {
        return true;
    }

    if let Some(ext) = rel_path.extension().and_then(|e| e.to_str()) {
        let ext_lower = ext.to_ascii_lowercase();
        if FORBIDDEN_EXTS.contains(&ext_lower.as_str()) {
            return true;
        }
    }

    false
}

fn sanitize_readonly_asset_mode(rel_path: &str, mode: Option<u32>) -> Result<u32, SessionError> {
    let Some(raw) = mode else {
        return Ok(0o444);
    };
    let file_type = raw & 0o170_000;
    if file_type != 0 && file_type != 0o100_000 {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: rel_path.to_string(),
            reason: format!("non-regular file mode {raw:#o} (symlink/special file rejected)"),
        });
    }
    if (raw & 0o6000) != 0 {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: rel_path.to_string(),
            reason: format!("setuid/setgid bit rejected in mode {raw:#o}"),
        });
    }
    // Strip all write bits; allow executable read-only (0o555) only if exec bit was requested.
    if (raw & 0o111) != 0 {
        Ok(0o555)
    } else {
        Ok(0o444)
    }
}

fn contains_private_key_pem(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        || text.contains("-----BEGIN RSA PRIVATE KEY-----")
        || text.contains("-----BEGIN EC PRIVATE KEY-----")
        || text.contains("-----BEGIN PRIVATE KEY-----")
        || text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

/// Walks `root` recursively and fails closed if any symlink inside `root`
/// resolves outside `root` (or has an absolute target).
pub fn verify_no_escaping_symlinks(root: &Path) -> Result<(), SessionError> {
    let canonical_root = fs::canonicalize(root).map_err(|source| SessionError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(SessionError::Io { path: dir, source }),
        };
        for entry in entries {
            let entry = entry.map_err(|source| SessionError::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|source| SessionError::Io {
                path: path.clone(),
                source,
            })?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).map_err(|source| SessionError::Io {
                    path: path.clone(),
                    source,
                })?;
                if target.is_absolute() {
                    return Err(SessionError::WorkflowAssetRejected {
                        rel_path: path.display().to_string(),
                        reason: format!(
                            "escaping absolute symlink detected: -> {}",
                            target.display()
                        ),
                    });
                }
                let joined = dir.join(&target);
                let resolved =
                    fs::canonicalize(&joined).map_err(|_| SessionError::WorkflowAssetRejected {
                        rel_path: path.display().to_string(),
                        reason: format!(
                            "dangling or escaping symlink detected: -> {}",
                            target.display()
                        ),
                    })?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(SessionError::WorkflowAssetRejected {
                        rel_path: path.display().to_string(),
                        reason: format!(
                            "symlink escapes projection root: -> {}",
                            resolved.display()
                        ),
                    });
                }
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_components(root: &Path, target_dir: &Path) -> Result<(), SessionError> {
    let Ok(rel) = target_dir.strip_prefix(root) else {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: target_dir.display().to_string(),
            reason: "target directory is outside staging root".to_string(),
        });
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: cur.display().to_string(),
                reason: "symlink component encountered inside projection path".to_string(),
            });
        }
    }
    Ok(())
}

fn agent_config_dir_for_agent(agent: &str) -> Option<&'static str> {
    match agent.to_ascii_lowercase().as_str() {
        "claude" | "cc" | "claude-code" => Some(".claude"),
        "codex" | "cod" => Some(".codex"),
        "agy" | "antigravity" => Some(".gemini"),
        "grok" | "xai" => Some(".grok"),
        _ => None,
    }
}

fn is_protected_session_history_path(rel_path: &Path) -> bool {
    const PROTECTED_DIRS: &[&str] = &["projects", "sessions", "todos", "debug", "telemetry"];
    for comp in rel_path.components() {
        if let Component::Normal(os) = comp {
            let lower = os.to_string_lossy().to_ascii_lowercase();
            if PROTECTED_DIRS.contains(&lower.as_str()) {
                return true;
            }
        }
    }
    if let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == "history.jsonl"
            || lower.ends_with(".jsonl")
            || lower.ends_with(".db")
            || lower.ends_with(".sqlite")
            || lower.ends_with(".sqlite3")
            || lower.ends_with(".wal")
            || lower.ends_with(".shm")
        {
            return true;
        }
    }
    false
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ProjectedAssetEntry {
    rel_path: String,
    generation: u64,
    sha256: String,
    mode: u32,
}

#[cfg(unix)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct WorkflowSyncManifest {
    entries: BTreeMap<String, ProjectedAssetEntry>,
}

#[cfg(unix)]
fn rel_path_to_posix_key(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_str()?.to_string()),
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

#[cfg(unix)]
fn read_regular_file_nofollow(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(unix)]
fn read_regular_file_sha256_nofollow(path: &Path) -> Option<String> {
    read_regular_file_nofollow(path).map(|bytes| sha256_hex(&bytes))
}

#[cfg(unix)]
fn verify_existing_dir_no_symlinks(root: &Path, rel_dir: &Path) -> bool {
    let mut cur = root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            return false;
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            _ => return false,
        }
    }
    true
}

#[cfg(unix)]
fn ensure_home_subdir_no_symlinks(
    home_dir: &Path,
    rel_dir: &Path,
    dev_uid: u32,
    dev_gid: u32,
    namespace_mode: NamespaceMode,
    os_ops: &dyn GuestOsOps,
) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let mut cur = home_dir.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            return false;
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return false;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Err(mk_err) = fs::create_dir(&cur) {
                    warn!(path = %cur.display(), error = %mk_err, "failed to create guest dir");
                    return false;
                }
                let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o750));
                if namespace_mode == NamespaceMode::LinuxKernel {
                    let _ = os_ops.chown(&cur, dev_uid, dev_gid);
                }
            }
            Err(_) => return false,
        }
    }
    true
}

#[cfg(unix)]
fn load_workflow_sync_manifest(home_dir: &Path) -> Option<WorkflowSyncManifest> {
    let rel_dir = Path::new(SYNC_MANIFEST_REL_DIR);
    let state_dir = home_dir.join(rel_dir);
    let manifest_path = state_dir.join(SYNC_MANIFEST_FILENAME);

    if !state_dir.exists() {
        // Verify no symlink exists along `.local` or `.local/state`.
        let mut cur = home_dir.to_path_buf();
        for comp in rel_dir.components() {
            if let Component::Normal(part) = comp {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => return None,
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => return None,
                }
            }
        }
        return Some(WorkflowSyncManifest::default());
    }

    if !verify_existing_dir_no_symlinks(home_dir, rel_dir) {
        warn!(path = %state_dir.display(), "refusing symlink component in sync manifest directory");
        return None;
    }

    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                warn!(path = %manifest_path.display(), "refusing non-regular sync manifest path");
                return None;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Some(WorkflowSyncManifest::default());
        }
        Err(err) => {
            warn!(path = %manifest_path.display(), error = %err, "failed to stat sync manifest");
            return None;
        }
    }

    let Some(raw) = read_regular_file_nofollow(&manifest_path) else {
        warn!(path = %manifest_path.display(), "failed to read sync manifest safely");
        return None;
    };
    match serde_json::from_slice::<WorkflowSyncManifest>(&raw) {
        Ok(manifest) => Some(manifest),
        Err(err) => {
            warn!(path = %manifest_path.display(), error = %err, "ignoring corrupt sync manifest (preserving existing files)");
            Some(WorkflowSyncManifest::default())
        }
    }
}

#[cfg(unix)]
fn persist_workflow_sync_manifest(
    home_dir: &Path,
    manifest: &WorkflowSyncManifest,
    dev_uid: u32,
    dev_gid: u32,
    namespace_mode: NamespaceMode,
    os_ops: &dyn GuestOsOps,
) -> bool {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let rel_dir = Path::new(SYNC_MANIFEST_REL_DIR);
    if !ensure_home_subdir_no_symlinks(home_dir, rel_dir, dev_uid, dev_gid, namespace_mode, os_ops)
    {
        return false;
    }

    let state_dir = home_dir.join(rel_dir);
    let manifest_path = state_dir.join(SYNC_MANIFEST_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&manifest_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        warn!(path = %manifest_path.display(), "refusing to overwrite non-regular sync manifest");
        return false;
    }

    let Ok(payload) = serde_json::to_vec_pretty(manifest) else {
        return false;
    };

    let seq = CREDENTIAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = state_dir.join(format!(".sync-manifest.tmp.{}.{seq}", std::process::id()));
    let write_res: Result<(), std::io::Error> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        warn!(path = %tmp_path.display(), error = %err, "failed to write temp sync manifest");
        return false;
    }

    if namespace_mode == NamespaceMode::LinuxKernel
        && let Err(err) = os_ops.chown(&tmp_path, 0, 0)
    {
        let _ = fs::remove_file(&tmp_path);
        warn!(path = %tmp_path.display(), error = %err, "failed to chown temp sync manifest");
        return false;
    }

    if let Ok(meta) = fs::symlink_metadata(&manifest_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return false;
    }

    if let Err(err) = fs::rename(&tmp_path, &manifest_path) {
        let _ = fs::remove_file(&tmp_path);
        warn!(path = %manifest_path.display(), error = %err, "failed to persist sync manifest");
        return false;
    }
    true
}

#[cfg(unix)]
fn read_regular_file_nofollow_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

#[cfg(unix)]
const MAX_GUEST_SEED_CONFIG_BYTES: usize = 1024 * 1024;

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn merge_writable_home_json<F>(
    home_dir: &Path,
    rel_path: &Path,
    dev_uid: u32,
    dev_gid: u32,
    namespace_mode: NamespaceMode,
    os_ops: &dyn GuestOsOps,
    mutator: F,
) -> bool
where
    F: FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> bool,
{
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent_rel) = rel_path.parent()
        && !parent_rel.as_os_str().is_empty()
        && !ensure_home_subdir_no_symlinks(
            home_dir,
            parent_rel,
            dev_uid,
            dev_gid,
            namespace_mode,
            os_ops,
        )
    {
        return false;
    }

    let dst_path = home_dir.join(rel_path);
    let (mut obj, orig_sha) = match fs::symlink_metadata(&dst_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (serde_json::Map::new(), None),
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() > MAX_GUEST_SEED_CONFIG_BYTES as u64
            {
                warn!(
                    path = %dst_path.display(),
                    "refusing to seed non-regular, symlink, or oversized guest config"
                );
                return false;
            }
            let Some(raw) =
                read_regular_file_nofollow_bounded(&dst_path, MAX_GUEST_SEED_CONFIG_BYTES)
            else {
                return false;
            };
            let sha = sha256_hex(&raw);
            let Ok(text) = std::str::from_utf8(&raw) else {
                warn!(
                    path = %dst_path.display(),
                    "refusing to overwrite non-UTF-8 guest JSON config"
                );
                return false;
            };
            if text.trim().is_empty() {
                (serde_json::Map::new(), Some(sha))
            } else {
                match serde_json::from_str::<serde_json::Value>(text) {
                    Ok(serde_json::Value::Object(map)) => (map, Some(sha)),
                    _ => {
                        warn!(
                            path = %dst_path.display(),
                            "refusing to overwrite malformed or non-object guest JSON config"
                        );
                        return false;
                    }
                }
            }
        }
        Err(_) => return false,
    };

    if !mutator(&mut obj) {
        return false;
    }

    let Ok(payload) = serde_json::to_vec_pretty(&serde_json::Value::Object(obj)) else {
        return false;
    };
    let Some(dst_parent) = dst_path.parent() else {
        return false;
    };
    let seq = CREDENTIAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dst_parent.join(format!(".cfg.tmp.{}.{seq}", std::process::id()));
    let mut tmp_file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(err) => {
            warn!(path = %dst_path.display(), error = %err, "failed to create temp seeded guest config");
            return false;
        }
    };
    let write_res: Result<(), std::io::Error> = (|| {
        tmp_file.write_all(&payload)?;
        tmp_file.write_all(b"\n")?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        warn!(path = %dst_path.display(), error = %err, "failed to stage seeded guest config");
        return false;
    }

    if namespace_mode == NamespaceMode::LinuxKernel
        && let Err(err) = os_ops.chown(&tmp_path, dev_uid, dev_gid)
    {
        let _ = fs::remove_file(&tmp_path);
        warn!(path = %dst_path.display(), error = %err, "failed to chown seeded guest config");
        return false;
    }

    match orig_sha {
        None => match fs::hard_link(&tmp_path, &dst_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                // Target appeared concurrently; leave the concurrent writer intact.
                let _ = fs::remove_file(&tmp_path);
                false
            }
            Err(_) => {
                // Fallback when filesystem disallows hard links: re-verify NotFound before rename.
                if matches!(
                    fs::symlink_metadata(&dst_path),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) && fs::rename(&tmp_path, &dst_path).is_ok()
                {
                    true
                } else {
                    let _ = fs::remove_file(&tmp_path);
                    false
                }
            }
        },
        Some(expected_sha) => {
            let unchanged = fs::symlink_metadata(&dst_path)
                .ok()
                .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                && read_regular_file_nofollow_bounded(&dst_path, MAX_GUEST_SEED_CONFIG_BYTES)
                    .is_some_and(|b| sha256_hex(&b).eq_ignore_ascii_case(&expected_sha));
            if !unchanged {
                let _ = fs::remove_file(&tmp_path);
                return false;
            }
            if let Err(err) = fs::rename(&tmp_path, &dst_path) {
                let _ = fs::remove_file(&tmp_path);
                warn!(path = %dst_path.display(), error = %err, "failed to commit seeded guest config");
                return false;
            }
            true
        }
    }
}

/// Validates that `rel_path` targets ONLY an approved agent session history
/// store under `/home/dev` (`.claude/projects/-workspace/*.jsonl`,
/// `.codex/sessions/**/*.jsonl`, or `.grok/sessions/**/*.json{,l}`), with zero
/// path traversal, zero dotfiles, and zero credential/config paths.
pub fn validate_seed_home_session_rel_path(rel_path: &str) -> Result<PathBuf, SessionError> {
    if rel_path.is_empty()
        || rel_path.len() > 512
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.contains("//")
        || rel_path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || contains_forbidden_guest_brand(rel_path)
    {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: rel_path.to_string(),
            reason: "invalid seed session relative path".to_string(),
        });
    }

    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: rel_path.to_string(),
                reason: "path traversal component rejected".to_string(),
            });
        }
    }

    let filename = *parts.last().expect("non-empty parts");
    if filename.starts_with('.') {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: rel_path.to_string(),
            reason: "hidden dotfile rejected".to_string(),
        });
    }

    let allowed = match parts.as_slice() {
        [".claude", "projects", "-workspace", file] => file.ends_with(".jsonl"),
        [".claude", "projects", "-workspace", sid, "subagents", file] => {
            is_safe_session_dir_segment(sid) && file.ends_with(".jsonl")
        }
        [
            ".claude",
            "projects",
            "-workspace",
            sid,
            "tool-results",
            file,
        ] => is_safe_session_dir_segment(sid) && !file.is_empty() && !file.starts_with('.'),
        [".codex", "sessions", rest @ ..] if !rest.is_empty() => filename.ends_with(".jsonl"),
        [".grok", "sessions", rest @ ..] if !rest.is_empty() => {
            filename.ends_with(".json") || filename.ends_with(".jsonl")
        }
        _ => false,
    };
    if !allowed {
        return Err(SessionError::WorkflowAssetRejected {
            rel_path: rel_path.to_string(),
            reason: "path is outside allowed agent session roots".to_string(),
        });
    }

    let mut clean = PathBuf::new();
    for seg in parts {
        clean.push(seg);
    }
    Ok(clean)
}

fn is_safe_session_dir_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && !seg.starts_with('.')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates an optional `StartSession.ephemeral_session_mount_relpath` against
/// the strict allowlist of host-authoritative agent session roots.
pub fn validate_ephemeral_session_mount_relpath(raw: &str) -> Result<&'static str, SessionError> {
    match raw.trim() {
        ".claude/projects" => Ok(".claude/projects"),
        ".codex/sessions" => Ok(".codex/sessions"),
        ".grok/sessions" => Ok(".grok/sessions"),
        other => Err(SessionError::InvalidGuestPath {
            path: other.to_string(),
            reason: "ephemeral_session_mount_relpath is outside allowed session roots".to_string(),
        }),
    }
}

#[cfg(unix)]
fn seed_file_dev_ino(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn seed_file_dev_ino(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

fn ensure_seed_path_no_symlinks(
    base: &Path,
    rel: &Path,
    display_rel: &str,
) -> Result<(), SessionError> {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: display_rel.to_string(),
                reason: "non-normal path component rejected".to_string(),
            });
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(SessionError::WorkflowAssetRejected {
                rel_path: display_rel.to_string(),
                reason: format!("symlink rejected at {}", cur.display()),
            });
        }
    }
    Ok(())
}

fn create_dirs_owned(
    base: &Path,
    rel_dir: &Path,
    namespace_mode: NamespaceMode,
    dev_uid: u32,
    dev_gid: u32,
    os_ops: &dyn GuestOsOps,
) -> Result<(), SessionError> {
    let mut cur = base.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SessionError::WorkflowAssetRejected {
                    rel_path: rel_dir.display().to_string(),
                    reason: format!("expected directory at {}", cur.display()),
                });
            }
            continue;
        }
        fs::create_dir(&cur).map_err(|source| SessionError::Io {
            path: cur.clone(),
            source,
        })?;
        if namespace_mode == NamespaceMode::LinuxKernel {
            let _ = os_ops.chown(&cur, dev_uid, dev_gid);
        }
    }
    Ok(())
}

/// Safely removes stale 0-byte empty `.jsonl` files under `<home_dir>/.claude/projects/*/`
/// that are older than `min_age`, without following symlinks or touching non-empty/recent files.
pub(crate) fn prune_stale_empty_claude_jsonl_files(home_dir: &Path, min_age: Duration) -> usize {
    let projects_dir = home_dir.join(".claude").join("projects");
    let Ok(root_meta) = fs::symlink_metadata(&projects_dir) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return 0;
    }
    let Ok(project_entries) = fs::read_dir(&projects_dir) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for proj_entry in project_entries.flatten() {
        let proj_path = proj_entry.path();
        let Ok(proj_meta) = fs::symlink_metadata(&proj_path) else {
            continue;
        };
        if proj_meta.file_type().is_symlink() || !proj_meta.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&proj_path) else {
            continue;
        };
        for file_entry in files.flatten() {
            let file_path = file_entry.path();
            let Some(name) = file_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".jsonl") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&file_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() != 0 {
                continue;
            }
            let Ok(mtime) = meta.modified() else {
                continue;
            };
            if now.duration_since(mtime).is_ok_and(|age| age > min_age)
                && fs::remove_file(&file_path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

/// Idempotently seeds safe writable agent home defaults (such as interactive
/// statusLine commands pointing at Layer 2 `/opt/tools/statusline/<agent>.py`,
/// onboarding completion flags, and `/workspace` trust) without overwriting
/// existing user preferences or following symlinks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seed_guest_agent_home_defaults(
    home_dir: &Path,
    tools_dir: &Path,
    agent: &str,
    dev_uid: u32,
    dev_gid: u32,
    namespace_mode: NamespaceMode,
    os_ops: &dyn GuestOsOps,
    allow_empty_prune: bool,
) -> usize {
    #[cfg(not(unix))]
    {
        let _ = (
            home_dir,
            tools_dir,
            agent,
            dev_uid,
            dev_gid,
            namespace_mode,
            os_ops,
            allow_empty_prune,
        );
        return 0;
    }

    #[cfg(unix)]
    {
        let mut updated = 0usize;
        match agent {
            "claude" => {
                // 1. Writable `<home_dir>/.claude.json`: skip first-run onboarding
                //    wizard & trust `/workspace` while preserving user keys.
                if merge_writable_home_json(
                    home_dir,
                    Path::new(".claude.json"),
                    dev_uid,
                    dev_gid,
                    namespace_mode,
                    os_ops,
                    |root| {
                        let mut changed = false;
                        if !root.contains_key("hasCompletedOnboarding") {
                            root.insert(
                                "hasCompletedOnboarding".to_string(),
                                serde_json::Value::Bool(true),
                            );
                            changed = true;
                        }
                        if !root.contains_key("theme") {
                            root.insert(
                                "theme".to_string(),
                                serde_json::Value::String("dark".to_string()),
                            );
                            changed = true;
                        }
                        if !root.contains_key("projects") {
                            root.insert(
                                "projects".to_string(),
                                serde_json::Value::Object(serde_json::Map::new()),
                            );
                            changed = true;
                        }
                        if let Some(proj_map) =
                            root.get_mut("projects").and_then(|v| v.as_object_mut())
                        {
                            if !proj_map.contains_key(GUEST_WORKSPACE_DIR) {
                                proj_map.insert(
                                    GUEST_WORKSPACE_DIR.to_string(),
                                    serde_json::Value::Object(serde_json::Map::new()),
                                );
                                changed = true;
                            }
                            if let Some(ws) = proj_map
                                .get_mut(GUEST_WORKSPACE_DIR)
                                .and_then(|v| v.as_object_mut())
                            {
                                if !ws.contains_key("hasTrustDialogAccepted") {
                                    ws.insert(
                                        "hasTrustDialogAccepted".to_string(),
                                        serde_json::Value::Bool(true),
                                    );
                                    changed = true;
                                }
                                if !ws.contains_key("hasCompletedProjectOnboarding") {
                                    ws.insert(
                                        "hasCompletedProjectOnboarding".to_string(),
                                        serde_json::Value::Bool(true),
                                    );
                                    changed = true;
                                }
                            }
                        }
                        changed
                    },
                ) {
                    updated += 1;
                }

                // 2. Writable `<home_dir>/.claude/settings.json`: wire built-in
                //    Layer 2 statusline script (if present) and repair missing or
                //    broken/stale `statusLine` values + skip redundant
                //    dangerous-mode confirmation prompt.
                let has_statusline = tools_dir.join("statusline/claude.py").is_file();
                if merge_writable_home_json(
                    home_dir,
                    Path::new(".claude/settings.json"),
                    dev_uid,
                    dev_gid,
                    namespace_mode,
                    os_ops,
                    |settings| {
                        let mut changed = false;
                        if has_statusline
                            && !settings.get("statusLine").is_some_and(|v| {
                                is_valid_guest_statusline_entry(v, home_dir, tools_dir)
                            })
                        {
                            settings.insert(
                                "statusLine".to_string(),
                                serde_json::json!({
                                    "type": "command",
                                    "command": format!(
                                        "python3 -B {}/statusline/claude.py",
                                        GUEST_TOOLS_DIR
                                    ),
                                }),
                            );
                            changed = true;
                        }
                        if !settings.contains_key("skipDangerousModePermissionPrompt") {
                            settings.insert(
                                "skipDangerousModePermissionPrompt".to_string(),
                                serde_json::Value::Bool(true),
                            );
                            changed = true;
                        }
                        changed
                    },
                ) {
                    updated += 1;
                }
                // 3. Auto-prune dead 0-byte empty Claude `.jsonl` files ONLY when
                //    no sibling session is active/starting in this VM (before our own
                //    child process is spawned), so any 0-byte crash leftover is healed
                //    immediately while an open transcript can never be unlinked.
                if allow_empty_prune {
                    prune_stale_empty_claude_jsonl_files(home_dir, Duration::ZERO);
                }
            }
            "agy" => {
                let has_statusline = tools_dir.join("statusline/agy.py").is_file();
                if merge_writable_home_json(
                    home_dir,
                    Path::new(".gemini/antigravity-cli/settings.json"),
                    dev_uid,
                    dev_gid,
                    namespace_mode,
                    os_ops,
                    |settings| {
                        let mut changed = false;
                        if has_statusline
                            && !settings.get("statusLine").is_some_and(|v| {
                                is_valid_guest_statusline_entry(v, home_dir, tools_dir)
                            })
                        {
                            settings.insert(
                                "statusLine".to_string(),
                                serde_json::json!({
                                    "command": format!(
                                        "python3 -B {}/statusline/agy.py",
                                        GUEST_TOOLS_DIR
                                    ),
                                }),
                            );
                            changed = true;
                        }
                        if !settings.contains_key("trustedWorkspaces") {
                            settings.insert(
                                "trustedWorkspaces".to_string(),
                                serde_json::json!([GUEST_WORKSPACE_DIR]),
                            );
                            changed = true;
                        } else if let Some(arr) = settings
                            .get_mut("trustedWorkspaces")
                            .and_then(|v| v.as_array_mut())
                            && !arr.iter().any(|v| v.as_str() == Some(GUEST_WORKSPACE_DIR))
                        {
                            arr.push(serde_json::Value::String(GUEST_WORKSPACE_DIR.to_string()));
                            changed = true;
                        }
                        changed
                    },
                ) {
                    updated += 1;
                }
            }
            _ => {}
        }
        updated
    }
}

/// Projects validated read-only workflow assets from `gen_dir` into
/// `<home_dir>/.{claude,codex,gemini,grok}/...` as regular read-only files
/// (`0444` or `0555`, owned `0:0` in `LinuxKernel` mode) tracked by a persisted
/// neutral manifest at `<home_dir>/.local/state/.sync-manifest.json`.
///
/// Guarantees:
/// - Never projects symlinks into `<home_dir>` (eliminates `/run/sys-state/workflow/gen-*`
///   `realpath` leaks) while cleanly migrating legacy `/run/sys-state/workflow/current/...`
///   symlinks to regular files.
/// - Never follows or clobbers non-legacy symlinks, unmanaged files, user-modified
///   files (SHA-256 mismatch against manifest), credentials, or conversation history.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn project_workflow_assets_to_home_dir(
    home_dir: &Path,
    gen_dir: &Path,
    agent: &str,
    generation: u64,
    rel_paths: &[PathBuf],
    namespace_mode: NamespaceMode,
    dev_uid: u32,
    dev_gid: u32,
    os_ops: &dyn GuestOsOps,
) -> BTreeSet<PathBuf> {
    project_workflow_assets_to_home_dir_with_truncation(
        home_dir,
        gen_dir,
        agent,
        generation,
        rel_paths,
        false,
        namespace_mode,
        dev_uid,
        dev_gid,
        os_ops,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn project_workflow_assets_to_home_dir_with_truncation(
    home_dir: &Path,
    gen_dir: &Path,
    agent: &str,
    generation: u64,
    rel_paths: &[PathBuf],
    truncated: bool,
    namespace_mode: NamespaceMode,
    dev_uid: u32,
    dev_gid: u32,
    os_ops: &dyn GuestOsOps,
) -> BTreeSet<PathBuf> {
    let mut active_files = BTreeSet::new();
    #[cfg(not(unix))]
    {
        let _ = (
            home_dir,
            gen_dir,
            agent,
            generation,
            rel_paths,
            truncated,
            namespace_mode,
            dev_uid,
            dev_gid,
            os_ops,
        );
        return active_files;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let Some(loaded_manifest) = load_workflow_sync_manifest(home_dir) else {
            return active_files;
        };

        let workflow_current_prefix = format!("{GUEST_WORKFLOW_ASSETS_DIR}/current/");
        let mut next_manifest = WorkflowSyncManifest::default();

        for rel in rel_paths {
            let first_comp = rel
                .components()
                .next()
                .and_then(|c| match c {
                    Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .unwrap_or("");

            let home_rel = if matches!(first_comp, ".claude" | ".codex" | ".gemini" | ".grok") {
                rel.clone()
            } else if let Some(ai_dir) = agent_config_dir_for_agent(agent) {
                Path::new(ai_dir).join(rel)
            } else {
                continue;
            };

            let Some(home_rel_key) = rel_path_to_posix_key(&home_rel) else {
                continue;
            };

            if contains_forbidden_guest_brand(&rel.to_string_lossy())
                || contains_forbidden_guest_brand(&home_rel_key)
                || is_forbidden_credential_path(&home_rel)
                || is_protected_session_history_path(&home_rel)
                || matches!(
                    home_rel_key.as_str(),
                    ".claude/workstation-settings.json" | ".claude/workstation-mcp.json"
                )
            {
                // Keep per-session workstation settings/MCP strictly isolated inside
                // each session's private workflow mount (`/run/sys-state/workflow/current/...`)
                // so concurrent Claude sessions never clobber each other in shared `/home/dev`.
                continue;
            }

            let src_path = gen_dir.join(rel);
            if ensure_no_symlink_components(gen_dir, &src_path).is_err() {
                continue;
            }
            let Ok(src_meta) = fs::symlink_metadata(&src_path) else {
                continue;
            };
            if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                continue;
            }
            let dst_mode = if (src_meta.permissions().mode() & 0o111) != 0 {
                0o555
            } else {
                0o444
            };
            let Some(src_bytes) = read_regular_file_nofollow(&src_path) else {
                continue;
            };
            let src_sha = sha256_hex(&src_bytes);

            // Walk parent directories under `home_dir`, creating missing dirs with
            // `0750` (`dev_uid:dev_gid` in `LinuxKernel` mode) and refusing ANY symlink.
            let Some(parent_rel) = home_rel.parent() else {
                continue;
            };
            if !ensure_home_subdir_no_symlinks(
                home_dir,
                parent_rel,
                dev_uid,
                dev_gid,
                namespace_mode,
                os_ops,
            ) {
                continue;
            }

            let dst_path = home_dir.join(&home_rel);
            enum ReplacePolicy {
                CreateNew,
                ReplaceLegacySymlink,
                ReplaceManagedFile(String),
            }
            let policy = match fs::symlink_metadata(&dst_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => ReplacePolicy::CreateNew,
                Ok(meta) if meta.file_type().is_symlink() => {
                    let Ok(existing_target) = fs::read_link(&dst_path) else {
                        continue;
                    };
                    if existing_target
                        .to_string_lossy()
                        .starts_with(&workflow_current_prefix)
                    {
                        ReplacePolicy::ReplaceLegacySymlink
                    } else {
                        // Refuse symlink collision!
                        continue;
                    }
                }
                Ok(meta) if meta.file_type().is_file() => {
                    let Some(prev_entry) = loaded_manifest.entries.get(&home_rel_key) else {
                        // Unmanaged pre-existing regular file -> preserve untouched!
                        continue;
                    };
                    let Some(disk_sha) = read_regular_file_sha256_nofollow(&dst_path) else {
                        continue;
                    };
                    if !disk_sha.eq_ignore_ascii_case(&prev_entry.sha256) {
                        // User-modified managed file -> preserve untouched!
                        continue;
                    }
                    ReplacePolicy::ReplaceManagedFile(prev_entry.sha256.clone())
                }
                Ok(_) | Err(_) => continue,
            };

            let Some(dst_parent) = dst_path.parent() else {
                continue;
            };
            let seq = CREDENTIAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_path = dst_parent.join(format!(".wf.tmp.{}.{seq}", std::process::id()));

            let stage_res: Result<(), std::io::Error> = (|| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp_path)?;
                file.write_all(&src_bytes)?;
                file.sync_all()?;
                drop(file);
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(dst_mode))?;
                Ok(())
            })();
            if let Err(err) = stage_res {
                let _ = fs::remove_file(&tmp_path);
                warn!(path = %dst_path.display(), error = %err, "failed to stage workflow asset copy");
                continue;
            }

            if namespace_mode == NamespaceMode::LinuxKernel
                && let Err(err) = os_ops.chown(&tmp_path, 0, 0)
            {
                let _ = fs::remove_file(&tmp_path);
                warn!(path = %dst_path.display(), error = %err, "failed to chown workflow asset copy");
                continue;
            }

            let installed = match policy {
                ReplacePolicy::CreateNew => match fs::hard_link(&tmp_path, &dst_path) {
                    Ok(()) => {
                        let _ = fs::remove_file(&tmp_path);
                        true
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let _ = fs::remove_file(&tmp_path);
                        false
                    }
                    Err(_) => {
                        // Fallback if filesystem disallows hard links: re-verify NotFound then rename.
                        match fs::symlink_metadata(&dst_path) {
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                if let Err(rn_err) = fs::rename(&tmp_path, &dst_path) {
                                    let _ = fs::remove_file(&tmp_path);
                                    warn!(path = %dst_path.display(), error = %rn_err, "failed to install workflow asset copy");
                                    false
                                } else {
                                    true
                                }
                            }
                            _ => {
                                let _ = fs::remove_file(&tmp_path);
                                false
                            }
                        }
                    }
                },
                ReplacePolicy::ReplaceLegacySymlink => {
                    let still_legacy = fs::symlink_metadata(&dst_path)
                        .ok()
                        .is_some_and(|m| m.file_type().is_symlink())
                        && fs::read_link(&dst_path).ok().is_some_and(|t| {
                            t.to_string_lossy().starts_with(&workflow_current_prefix)
                        });
                    if !still_legacy {
                        let _ = fs::remove_file(&tmp_path);
                        false
                    } else if let Err(err) = fs::rename(&tmp_path, &dst_path) {
                        let _ = fs::remove_file(&tmp_path);
                        warn!(path = %dst_path.display(), error = %err, "failed to migrate legacy workflow symlink");
                        false
                    } else {
                        true
                    }
                }
                ReplacePolicy::ReplaceManagedFile(expected_sha) => {
                    let still_managed = fs::symlink_metadata(&dst_path)
                        .ok()
                        .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                        && read_regular_file_sha256_nofollow(&dst_path)
                            .is_some_and(|s| s.eq_ignore_ascii_case(&expected_sha));
                    if !still_managed {
                        let _ = fs::remove_file(&tmp_path);
                        false
                    } else if let Err(err) = fs::rename(&tmp_path, &dst_path) {
                        let _ = fs::remove_file(&tmp_path);
                        warn!(path = %dst_path.display(), error = %err, "failed to update managed workflow asset copy");
                        false
                    } else {
                        true
                    }
                }
            };

            if installed {
                next_manifest.entries.insert(
                    home_rel_key.clone(),
                    ProjectedAssetEntry {
                        rel_path: home_rel_key,
                        generation,
                        sha256: src_sha,
                        mode: dst_mode,
                    },
                );
                active_files.insert(dst_path);
            }
        }

        // Stale cleanup: remove only regular files recorded in the persisted
        // manifest belonging to THIS agent's config directory that are no longer
        // active AND still match their recorded SHA-256.
        // NEVER prune when `truncated == true` (incomplete/frame-capped generation):
        // preserve all previously managed entries cleanly!
        let current_agent_dir = agent_config_dir_for_agent(agent);
        for (old_key, old_entry) in &loaded_manifest.entries {
            if next_manifest.entries.contains_key(old_key) {
                continue;
            }
            if truncated {
                next_manifest
                    .entries
                    .insert(old_key.clone(), old_entry.clone());
                continue;
            }
            let Ok(old_rel) = validate_workflow_rel_path(old_key) else {
                continue;
            };
            let first_comp = old_rel
                .components()
                .next()
                .and_then(|c| match c {
                    Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .unwrap_or("");
            if !matches!(first_comp, ".claude" | ".codex" | ".gemini" | ".grok")
                || is_forbidden_credential_path(&old_rel)
                || is_protected_session_history_path(&old_rel)
            {
                continue;
            }
            if current_agent_dir.is_none_or(|agent_dir| first_comp != agent_dir) {
                next_manifest
                    .entries
                    .insert(old_key.clone(), old_entry.clone());
                continue;
            }
            let Some(old_parent_rel) = old_rel.parent() else {
                continue;
            };
            if !verify_existing_dir_no_symlinks(home_dir, old_parent_rel) {
                continue;
            }
            let old_path = home_dir.join(&old_rel);
            let Ok(meta) = fs::symlink_metadata(&old_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Some(disk_sha) = read_regular_file_sha256_nofollow(&old_path) else {
                continue;
            };
            if disk_sha.eq_ignore_ascii_case(&old_entry.sha256) {
                let _ = fs::remove_file(&old_path);
            }
        }

        let _ = persist_workflow_sync_manifest(
            home_dir,
            &next_manifest,
            dev_uid,
            dev_gid,
            namespace_mode,
            os_ops,
        );

        active_files
    }
}

fn split_statusline_shell_tokens(cmd: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\'
                && let Some(&next) = chars.peek()
                && matches!(next, '"' | '\\' | '$' | '`')
            {
                cur.push(chars.next().unwrap());
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                let next = chars.next()?;
                cur.push(next);
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '|' | ';' | '&' => {
                // R9 P2-10: Stop tokenizing at unquoted shell pipeline/command
                // separators (even without surrounding spaces, e.g. `/bin/echo hi|jq .`)
                // so only the leading command is validated.
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
                break;
            }
            '<' | '>' => {
                // R10-P2-09: Emit redirection operators as standalone tokens so
                // leading redirections (e.g. `</dev/null bash /workspace/...` or
                // `2>/dev/null python3 ...`) can be skipped cleanly instead of
                // truncating the executable!
                if in_token {
                    // Keep fd-prefixed redirections like `2>` attached to operator.
                    if cur.bytes().all(|b| b.is_ascii_digit()) {
                        cur.push(ch);
                        if matches!(chars.peek(), Some('>' | '&'))
                            && let Some(next) = chars.next()
                        {
                            cur.push(next);
                        }
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    } else {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                        let mut op = String::from(ch);
                        if matches!(chars.peek(), Some('>' | '<' | '&'))
                            && let Some(next) = chars.next()
                        {
                            op.push(next);
                        }
                        tokens.push(op);
                    }
                } else {
                    let mut op = String::from(ch);
                    if matches!(chars.peek(), Some('>' | '<' | '&'))
                        && let Some(next) = chars.next()
                    {
                        op.push(next);
                    }
                    tokens.push(op);
                }
            }
            other => {
                cur.push(other);
                in_token = true;
            }
        }
    }
    if in_single || in_double {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    Some(tokens)
}

fn check_guest_statusline_file_exists(target: &str, home_dir: &Path, tools_dir: &Path) -> bool {
    if let Some(rel) = target.strip_prefix(&format!("{GUEST_TOOLS_DIR}/")) {
        return tools_dir.join(rel).is_file();
    }
    if let Some(rel) = target.strip_prefix(&format!("{GUEST_HOME_DIR}/")) {
        return home_dir.join(rel).is_file();
    }
    // R9 P2-10: `/workspace/...` is mounted on demand AFTER home default seeding;
    // preserve valid workspace-private custom statusline commands!
    if target == GUEST_WORKSPACE_DIR || target.starts_with(&format!("{GUEST_WORKSPACE_DIR}/")) {
        return true;
    }
    if target.starts_with('/') {
        return Path::new(target).is_file();
    }
    true
}

fn is_valid_guest_statusline_entry(
    val: &serde_json::Value,
    home_dir: &Path,
    tools_dir: &Path,
) -> bool {
    let cmd = match val {
        serde_json::Value::String(s) => s.trim(),
        serde_json::Value::Object(obj) => {
            if let Some(t) = obj.get("type").and_then(serde_json::Value::as_str)
                && t != "command"
            {
                return false;
            }
            match obj.get("command").and_then(serde_json::Value::as_str) {
                Some(s) => s.trim(),
                None => return false,
            }
        }
        _ => return false,
    };
    if cmd.is_empty() {
        return false;
    }
    let Some(tokens) = split_statusline_shell_tokens(cmd) else {
        return false;
    };
    // Skip leading redirections (`</dev/null`, `2> /dev/null`), `VAR=val`
    // assignments, and benign `env` wrapper.
    let is_redir_op = |t: &str| {
        let rest = t.trim_start_matches(|c: char| c.is_ascii_digit());
        matches!(rest, "<" | ">" | ">>" | "<<" | "<&" | ">&" | "<>")
    };
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if is_redir_op(tok) {
            idx += 2;
            continue;
        }
        if tok == "env" || tok == "/usr/bin/env" {
            idx += 1;
            continue;
        }
        if let Some((k, _)) = tok.split_once('=')
            && !k.is_empty()
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            idx += 1;
            continue;
        }
        break;
    }
    let Some(exe) = tokens.get(idx) else {
        return false;
    };
    if exe.starts_with('/') && !check_guest_statusline_file_exists(exe, home_dir, tools_dir) {
        return false;
    }
    let exe_base = exe.rsplit('/').next().unwrap_or(exe.as_str());
    let args = &tokens[idx + 1..];
    // For interpreters (`python3`/`python`/`sh`/`bash`/`dash`), validate ONLY
    // the script operand (ignoring flags like `-B`/`-u` and trailing directory
    // arguments passed to the script itself!).
    if matches!(exe_base, "python3" | "python" | "sh" | "bash" | "dash") {
        let mut j = 0usize;
        while j < args.len() {
            let arg = args[j].as_str();
            if is_redir_op(arg) {
                j += 2;
                continue;
            }
            if arg == "--" {
                if let Some(script) = args.get(j + 1)
                    && script.starts_with('/')
                {
                    return check_guest_statusline_file_exists(script, home_dir, tools_dir);
                }
                return true;
            }
            if matches!(arg, "-c" | "-m")
                || (matches!(exe_base, "python3" | "python")
                    && (arg.starts_with("-c") || arg.starts_with("-m")))
                || (matches!(exe_base, "sh" | "bash" | "dash")
                    && arg.starts_with('-')
                    && arg[1..].contains('c'))
            {
                return true;
            }
            if matches!(arg, "-W" | "-X" | "-o" | "+o") {
                j += 2;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                j += 1;
                continue;
            }
            if arg.starts_with('/') {
                return check_guest_statusline_file_exists(arg, home_dir, tools_dir);
            }
            return true;
        }
    }
    true
}

fn make_tree_writable_for_cleanup(root: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![root.to_path_buf()];
        while let Some(p) = stack.pop() {
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                    if let Ok(rd) = fs::read_dir(&p) {
                        for entry in rd.flatten() {
                            stack.push(entry.path());
                        }
                    }
                } else {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = root;
}

/// Isolated POSIX PTY, signal, and Linux namespace child-setup wrappers.
#[cfg(unix)]
mod pty_unix {
    #![allow(unsafe_code)]

    use std::collections::BTreeMap;
    use std::ffi::{CString, OsString};
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt as StdCommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::Arc;
    #[cfg(target_os = "linux")]
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    use berth_protocol::BarrierPhase;
    use berth_protocol::MuxStream;
    use bytes::Bytes;
    #[cfg(target_os = "linux")]
    use serde::{Deserialize, Serialize};
    use tokio::io::unix::AsyncFd;
    use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
    use tracing::debug;

    use super::{
        INIT_GATE_FD_ENV, INIT_SPEC_FD_ENV, NamespaceMode, SESSION_GATEWAY_MAC,
        SESSION_GATEWAY_MAC_BYTES, SESSION_GUEST_MAC, SESSION_GUEST_MAC_BYTES, SESSION_SSHFS_HOST,
        SESSION_TUN_GATEWAY_IPV4, SessionError, SessionPaths, StartGate,
        extract_ipv4_from_ethernet, wrap_ipv4_in_ethernet,
    };
    #[cfg(target_os = "linux")]
    use crate::init::global_pid_registry;
    use crate::init::{GUEST_INBOX_DIR, GUEST_SYS_STATE_DIR, GUEST_WORKSTATION_MNT_DIR};

    #[cfg(target_os = "linux")]
    #[derive(Debug, Serialize, Deserialize)]
    struct SessionLaunchSpec {
        cwd: String,
        uid: u32,
        gid: u32,
        use_pipes: bool,
        argv: Vec<String>,
        env: BTreeMap<String, String>,
    }

    #[cfg(target_os = "linux")]
    const TRAMPOLINE_FORWARDED_SIGS: &[libc::c_int] = &[
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
    ];

    /// Dummy no-op signal handler required so Linux PID 1 (`SIGNAL_UNKILLABLE`)
    /// queues forwarded signals into its pending set instead of silently dropping
    /// them when their disposition would otherwise be `SIG_DFL`.
    #[cfg(target_os = "linux")]
    extern "C" fn trampoline_noop_handler(_sig: libc::c_int) {}

    /// Installs non-`SIG_DFL` handlers and blocks all forwarded signals + `SIGCHLD`
    /// BEFORE `fork()`, returning the blocked `sigset_t` for per-process `signalfd`.
    /// Eliminates both PID 1 default-signal drops and `waitpid` lost-wakeup races.
    #[cfg(target_os = "linux")]
    fn block_and_prepare_trampoline_signals() -> Option<libc::sigset_t> {
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = trampoline_noop_handler as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;

            for &sig in TRAMPOLINE_FORWARDED_SIGS {
                libc::sigaction(sig, &sa, std::ptr::null_mut());
                libc::sigaddset(&mut mask, sig);
            }
            libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
            libc::sigaddset(&mut mask, libc::SIGCHLD);

            for ignored in [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
                libc::signal(ignored, libc::SIG_IGN);
            }
            if libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) < 0 {
                return None;
            }
            Some(mask)
        }
    }

    #[cfg(target_os = "linux")]
    fn open_trampoline_signalfd(mask: &libc::sigset_t) -> Option<OwnedFd> {
        let fd = unsafe { libc::signalfd(-1, mask, libc::SFD_CLOEXEC) };
        if fd < 0 {
            None
        } else {
            // SAFETY: `signalfd` returned a freshly owned valid file descriptor.
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }

    #[cfg(target_os = "linux")]
    fn read_next_signalfd_sig(sfd: RawFd) -> Option<libc::c_int> {
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::signalfd_siginfo>();
        loop {
            let n =
                unsafe { libc::read(sfd, (&mut info as *mut libc::signalfd_siginfo).cast(), size) };
            if n == size as isize {
                return Some(info.ssi_signo as libc::c_int);
            }
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
    }

    #[cfg(target_os = "linux")]
    fn reset_child_signals() {
        unsafe {
            for &sig in TRAMPOLINE_FORWARDED_SIGS {
                libc::signal(sig, libc::SIG_DFL);
            }
            for sig in [libc::SIGCHLD, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
                libc::signal(sig, libc::SIG_DFL);
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        }
    }

    #[cfg(target_os = "linux")]
    fn redirect_stdio_to_dev_null() {
        let devnull = CString::new("/dev/null").expect("valid cstr");
        unsafe {
            let fd = libc::open(devnull.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if fd >= 0 {
                let _ = libc::dup2(fd, 0);
                let _ = libc::dup2(fd, 1);
                let _ = libc::dup2(fd, 2);
                if fd > 2 {
                    let _ = libc::close(fd);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn mirror_wait_status(status: libc::c_int) -> ! {
        if libc::WIFEXITED(status) {
            unsafe { libc::_exit(libc::WEXITSTATUS(status)) }
        }
        if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
                libc::kill(libc::getpid(), sig);
                libc::_exit(128 + sig);
            }
        }
        unsafe { libc::_exit(1) }
    }

    /// Synchronous session trampoline triggered via private root-only env vars
    /// (`_INIT_GATE_FD`, `_INIT_SPEC_FD`) with clean `argv = ["/sbin/init"]`.
    ///
    /// Runs inside the session's `CLONE_NEWNS | CLONE_NEWNET` with `CLONE_NEWPID`
    /// armed for its first `fork()`:
    /// 1. Reads [`SessionLaunchSpec`] from `spec_fd` and waits for explicit GO
    ///    (`b'G'`) on `gate_fd` (EOF aborts cleanly without launching).
    /// 2. Forks inner PID 1 inside the isolated PID namespace, which mounts a
    ///    clean `/proc` (NO `hidepid=2`!), forks PID 2 (the actual PTY/exec
    ///    workload running as unprivileged `dev` with sanitized env), reaps all
    ///    session zombies, and streams raw `waitpid` status back to the outer
    ///    supervisor for lossless exit/signal propagation.
    pub fn run_session_trampoline_from_env(gate_raw: &str, spec_raw: &str) -> ! {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (gate_raw, spec_raw);
            let _ = writeln!(io::stderr(), "session trampoline requires Linux namespaces");
            std::process::exit(126);
        }

        #[cfg(target_os = "linux")]
        {
            let Some(gate_fd) = gate_raw.parse::<RawFd>().ok().filter(|&f| f >= 3) else {
                unsafe { libc::_exit(126) }
            };
            let Some(spec_fd) = spec_raw.parse::<RawFd>().ok().filter(|&f| f >= 3) else {
                unsafe { libc::_exit(126) }
            };

            // SAFETY: `spec_fd` and `gate_fd` were explicitly inherited by this process.
            let mut spec_file = unsafe { std::fs::File::from_raw_fd(spec_fd) };
            let mut spec_bytes = Vec::new();
            if spec_file.read_to_end(&mut spec_bytes).is_err() {
                unsafe { libc::_exit(126) }
            }
            drop(spec_file);

            let Ok(spec) = serde_json::from_slice::<SessionLaunchSpec>(&spec_bytes) else {
                unsafe { libc::_exit(126) }
            };
            if spec.argv.is_empty() {
                unsafe { libc::_exit(126) }
            }

            // Wait for explicit GO (`b'G'`). EOF (cancel/setup failure) MUST abort.
            let mut gate_file = unsafe { std::fs::File::from_raw_fd(gate_fd) };
            let mut wake_buf = [0u8; 1];
            let got_go = loop {
                match gate_file.read(&mut wake_buf) {
                    Ok(1) => break wake_buf[0] == b'G',
                    Ok(_) => break false,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break false,
                }
            };
            drop(gate_file);
            if !got_go {
                unsafe { libc::_exit(125) }
            }

            let Ok((alive_rd, alive_wr)) = open_cloexec_pipe() else {
                unsafe { libc::_exit(126) }
            };
            let Ok((status_rd, status_wr)) = open_cloexec_pipe() else {
                unsafe { libc::_exit(126) }
            };

            let Some(sig_mask) = block_and_prepare_trampoline_signals() else {
                unsafe { libc::_exit(126) }
            };

            // First fork enters the armed `CLONE_NEWPID` namespace as PID 1.
            // SAFETY: Single-threaded synchronous process prior to Tokio init.
            let inner_pid = unsafe { libc::fork() };
            if inner_pid < 0 {
                unsafe { libc::_exit(126) }
            }

            if inner_pid > 0 {
                // Outer supervisor (root PID ns): release PTY/pipe FDs so EOF never hangs.
                drop(alive_rd);
                drop(status_wr);
                redirect_stdio_to_dev_null();

                let Some(sfd) = open_trampoline_signalfd(&sig_mask) else {
                    unsafe { libc::_exit(126) }
                };

                let mut raw_inner_st: libc::c_int = 0;
                'outer: loop {
                    loop {
                        let rc =
                            unsafe { libc::waitpid(inner_pid, &mut raw_inner_st, libc::WNOHANG) };
                        if rc == inner_pid {
                            break 'outer;
                        }
                        if rc == 0 {
                            break;
                        }
                        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                            break 'outer;
                        }
                    }
                    let Some(sig) = read_next_signalfd_sig(sfd.as_raw_fd()) else {
                        break 'outer;
                    };
                    if sig != libc::SIGCHLD {
                        unsafe {
                            let _ = libc::kill(inner_pid, sig);
                        }
                    }
                }

                // Prefer exact raw wait status reported by PID 1 for PID 2.
                let mut status_file = std::fs::File::from(status_rd);
                let mut st_buf = [0u8; 4];
                let final_st = if status_file.read_exact(&mut st_buf).is_ok() {
                    i32::from_ne_bytes(st_buf)
                } else {
                    raw_inner_st
                };
                drop(alive_wr);
                mirror_wait_status(final_st);
            }

            // ---- Inner PID 1 (isolated session PID namespace) ----
            drop(alive_wr);
            drop(status_rd);

            // Guarantee full PID-namespace teardown if outer supervisor dies (e.g. SIGKILL).
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                let mut pfd = libc::pollfd {
                    fd: alive_rd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = libc::poll(&mut pfd, 1, 0);
                if prc > 0 && (pfd.revents & libc::POLLHUP) != 0 {
                    libc::_exit(1);
                }
            }
            drop(alive_rd);

            // Mount a clean private procfs for THIS PID namespace — NO `hidepid=2`!
            let proc_c = CString::new("proc").expect("valid cstr");
            let proc_target_c = CString::new("/proc").expect("valid cstr");
            if unsafe {
                libc::mount(
                    proc_c.as_ptr(),
                    proc_target_c.as_ptr(),
                    proc_c.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            } < 0
            {
                unsafe { libc::_exit(126) }
            }

            // Fork PID 2 (the unprivileged agent/shell workload).
            let pid2 = unsafe { libc::fork() };
            if pid2 < 0 {
                unsafe { libc::_exit(126) }
            }

            if pid2 == 0 {
                // ---- PID 2: session leader + controlling terminal + unprivileged exec ----
                drop(status_wr);
                reset_child_signals();

                if unsafe { libc::setsid() } < 0 {
                    unsafe { libc::_exit(126) }
                }
                if !spec.use_pipes
                    && unsafe { libc::ioctl(0, libc::TIOCSCTTY as libc::Ioctl, 0) } < 0
                {
                    unsafe { libc::_exit(126) }
                }
                if unsafe { libc::setgroups(0, std::ptr::null()) } < 0 {
                    unsafe { libc::_exit(126) }
                }
                if spec.gid > 0 && unsafe { libc::setgid(spec.gid) } < 0 {
                    unsafe { libc::_exit(126) }
                }
                if spec.uid > 0 && unsafe { libc::setuid(spec.uid) } < 0 {
                    unsafe { libc::_exit(126) }
                }
                if std::env::set_current_dir(&spec.cwd).is_err() {
                    unsafe { libc::_exit(126) }
                }

                let err = std::process::Command::new(&spec.argv[0])
                    .args(&spec.argv[1..])
                    .env_clear()
                    .envs(&spec.env)
                    .exec();
                let _ = writeln!(io::stderr(), "failed to exec '{}': {err}", spec.argv[0]);
                let code = if err.kind() == io::ErrorKind::NotFound {
                    127
                } else {
                    126
                };
                unsafe { libc::_exit(code) }
            }

            // ---- Inner PID 1 reaper loop (race-free signalfd + nonblocking waitpid) ----
            redirect_stdio_to_dev_null();
            let Some(sfd) = open_trampoline_signalfd(&sig_mask) else {
                unsafe { libc::_exit(126) }
            };
            let mut status_file = std::fs::File::from(status_wr);

            loop {
                loop {
                    let mut st: libc::c_int = 0;
                    let rc = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
                    if rc == pid2 {
                        let _ = status_file.write_all(&st.to_ne_bytes());
                        let _ = status_file.flush();
                        drop(status_file);
                        unsafe { libc::_exit(0) }
                    }
                    if rc == 0 {
                        break;
                    }
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.raw_os_error() == Some(libc::ECHILD) {
                            unsafe { libc::_exit(0) }
                        }
                        unsafe { libc::_exit(1) }
                    }
                    // Reaped an orphaned descendant zombie; keep reaping until none ready.
                }

                let Some(sig) = read_next_signalfd_sig(sfd.as_raw_fd()) else {
                    unsafe { libc::_exit(1) }
                };
                if sig != libc::SIGCHLD {
                    unsafe {
                        // Target PID 2's session process group first, falling back to direct PID 2.
                        if libc::kill(-pid2, sig) < 0 {
                            let _ = libc::kill(pid2, sig);
                        }
                    }
                }
            }
        }
    }

    /// Synchronous `--exec-trampoline` entrypoint invoked via:
    /// `/sbin/init --exec-trampoline --gate-fd <FD> --cwd <PATH> -- <prog> [args...]`
    ///
    /// Waits on `<FD>` until EOF (or a wake byte), closes `<FD>`, `chdir`s into
    /// `<PATH>` (now resolving onto the live FUSE mount), and replaces this
    /// process in-place via `execvp(<prog>, argv)` preserving the exact PID.
    pub fn run_exec_trampoline(args: &[OsString]) -> ! {
        let mut gate_fd: Option<RawFd> = None;
        let mut cwd: Option<PathBuf> = None;
        let mut idx = 0usize;

        while idx < args.len() {
            match args[idx].to_str() {
                Some("--gate-fd") => {
                    idx += 1;
                    let Some(raw) = args.get(idx).and_then(|s| s.to_str()) else {
                        let _ = writeln!(io::stderr(), "exec trampoline: missing --gate-fd value");
                        std::process::exit(126);
                    };
                    match raw.parse::<RawFd>() {
                        Ok(fd) if fd >= 3 => gate_fd = Some(fd),
                        _ => {
                            let _ =
                                writeln!(io::stderr(), "exec trampoline: invalid --gate-fd {raw}");
                            std::process::exit(126);
                        }
                    }
                    idx += 1;
                }
                Some("--cwd") => {
                    idx += 1;
                    let Some(raw) = args.get(idx) else {
                        let _ = writeln!(io::stderr(), "exec trampoline: missing --cwd value");
                        std::process::exit(126);
                    };
                    cwd = Some(PathBuf::from(raw));
                    idx += 1;
                }
                Some("--") => {
                    idx += 1;
                    break;
                }
                other => {
                    let _ = writeln!(
                        io::stderr(),
                        "exec trampoline: unexpected argument {other:?}"
                    );
                    std::process::exit(126);
                }
            }
        }

        let Some(fd) = gate_fd else {
            let _ = writeln!(io::stderr(), "exec trampoline: --gate-fd is required");
            std::process::exit(126);
        };
        let Some(target_cwd) = cwd else {
            let _ = writeln!(io::stderr(), "exec trampoline: --cwd is required");
            std::process::exit(126);
        };
        let Some(prog) = args.get(idx) else {
            let _ = writeln!(io::stderr(), "exec trampoline: missing target command");
            std::process::exit(126);
        };
        let prog_args = &args[idx + 1..];

        // SAFETY: `fd` was explicitly inherited across exec as the read end of
        // the start-gate pipe (`fd >= 3`), and is uniquely owned by this process.
        let mut gate_file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut wake_buf = [0u8; 1];
        loop {
            match gate_file.read(&mut wake_buf) {
                Ok(_) => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = writeln!(
                        io::stderr(),
                        "exec trampoline: start gate read failed: {err}"
                    );
                    std::process::exit(126);
                }
            }
        }
        drop(gate_file);

        if let Err(err) = std::env::set_current_dir(&target_cwd) {
            let _ = writeln!(
                io::stderr(),
                "exec trampoline: chdir '{}' failed: {err}",
                target_cwd.display()
            );
            std::process::exit(126);
        }

        let err = std::process::Command::new(prog).args(prog_args).exec();
        let _ = writeln!(
            io::stderr(),
            "exec trampoline: failed to exec '{}': {err}",
            Path::new(prog).display()
        );
        let code = if err.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        };
        std::process::exit(code);
    }

    pub(crate) struct ExecPipes {
        stdin: ChildStdin,
        stdout: ChildStdout,
        stderr: ChildStderr,
    }

    pub(crate) enum SessionIo {
        Pty(PtyMaster),
        Pipes(ExecPipes),
    }

    pub(crate) struct PtyMaster {
        async_fd: AsyncFd<OwnedFd>,
    }

    impl PtyMaster {
        pub(crate) fn resize(&self, cols: u16, rows: u16) -> Result<(), SessionError> {
            set_pty_winsize(self.async_fd.as_raw_fd(), cols, rows)
        }

        pub(crate) fn configure_exec_mode(&self) -> Result<(), SessionError> {
            let fd = self.async_fd.as_raw_fd();
            let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: `fd` is an open PTY master fd and `termios` is valid writable memory.
            if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } < 0 {
                return Err(SessionError::Pty(format!(
                    "tcgetattr failed: {}",
                    io::Error::last_os_error()
                )));
            }
            // SAFETY: `tcgetattr` succeeded and initialized `termios`.
            let mut t = unsafe { termios.assume_init() };
            t.c_lflag &= !(libc::ECHO | libc::ECHONL);
            t.c_oflag &= !(libc::OPOST | libc::ONLCR);
            // SAFETY: `fd` is open and `t` is a valid termios struct.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) } < 0 {
                return Err(SessionError::Pty(format!(
                    "tcsetattr failed: {}",
                    io::Error::last_os_error()
                )));
            }
            Ok(())
        }

        async fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.async_fd.readable().await?;
                let fd = self.async_fd.as_raw_fd();
                // SAFETY: `fd` is an open non-blocking PTY master fd and `buf` is valid writable memory.
                let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if rc >= 0 {
                    return Ok(rc as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // Linux PTY masters return EIO once the slave side closes.
                if err.raw_os_error() == Some(libc::EIO) {
                    return Ok(0);
                }
                return Err(err);
            }
        }

        async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                let mut guard = self.async_fd.writable().await?;
                let fd = self.async_fd.as_raw_fd();
                // SAFETY: `fd` is an open non-blocking PTY master fd and `data` is valid readable memory.
                let rc = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
                if rc >= 0 {
                    data = &data[rc as usize..];
                    continue;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            Ok(())
        }
    }

    pub(crate) async fn pump_pty_stream(
        session_id: String,
        master: Arc<PtyMaster>,
        stream: MuxStream,
    ) {
        let (reader, writer) = stream.split();
        let m_in = Arc::clone(&master);
        let m_out = master;

        let sid_in = session_id.clone();
        let host_to_pty = async move {
            while let Ok(Some(chunk)) = reader.recv().await {
                if m_in.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            debug!(session_id = %sid_in, "PTY host->guest loop ended");
        };

        let sid_out = session_id;
        let pty_to_host = async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match m_out.read_chunk(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if writer
                            .send(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = writer.finish().await;
            debug!(session_id = %sid_out, "PTY guest->host loop ended");
        };

        let mut host_task = tokio::spawn(host_to_pty);
        pty_to_host.await;
        // Keep the reader half alive after sending `FIN` so `StreamMux`
        // flushes all queued PTY output + `FIN` frames before the stream handle
        // drops (avoiding an urgent `CANCEL` purge if the peer hasn't sent `FIN` yet;
        // wakes immediately on peer `FIN` or `mux.close()`).
        if tokio::time::timeout(std::time::Duration::from_secs(10), &mut host_task)
            .await
            .is_err()
        {
            host_task.abort();
        }
    }

    pub(crate) async fn pump_exec_pipes(
        session_id: String,
        pipes: ExecPipes,
        stream: MuxStream,
        stderr_out: Arc<std::sync::Mutex<Option<String>>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let ExecPipes {
            mut stdin,
            mut stdout,
            mut stderr,
        } = pipes;
        let (reader, writer) = stream.split();

        let sid_in = session_id.clone();
        let mut host_task = tokio::spawn(async move {
            while let Ok(Some(chunk)) = reader.recv().await {
                if stdin.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = stdin.shutdown().await;
            drop(stdin);
            debug!(session_id = %sid_in, "exec host->stdin loop ended (clean EOF)");
        });

        let sid_err = session_id.clone();
        let mut stderr_task = tokio::spawn(async move {
            const MAX_STDERR_CAPTURE: usize = 8 * 1024;
            let mut captured = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = MAX_STDERR_CAPTURE.saturating_sub(captured.len());
                        if remaining > 0 {
                            captured.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    }
                }
            }
            if !captured.is_empty() {
                debug!(
                    session_id = %sid_err,
                    stderr_bytes = captured.len(),
                    "exec child emitted stderr"
                );
            }
            captured
        });

        let mut stdout_bytes = 0usize;
        let mut buf = vec![0u8; 8192];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    stdout_bytes += n;
                    if writer
                        .send(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }

        // Keep child stderr strictly separate from stdout (NEVER mix stderr
        // warnings into the exec stdout stream / `-o` output file!). Store the
        // bounded diagnostic stderr on SessionContext so `SessionExited.stderr`
        // delivers it cleanly to the host!
        match tokio::time::timeout(std::time::Duration::from_secs(2), &mut stderr_task).await {
            Ok(Ok(stderr_buf)) if !stderr_buf.is_empty() => {
                let text = String::from_utf8_lossy(&stderr_buf).into_owned();
                if let Ok(mut slot) = stderr_out.lock() {
                    *slot = Some(text);
                }
            }
            Err(_) => {
                stderr_task.abort();
            }
            _ => {}
        }

        let _ = writer.finish().await;
        debug!(session_id = %session_id, stdout_bytes, "exec stdout->host loop ended");

        if tokio::time::timeout(std::time::Duration::from_secs(10), &mut host_task)
            .await
            .is_err()
        {
            host_task.abort();
        }
    }

    #[cfg(not(all(target_os = "linux", target_env = "musl")))]
    pub(crate) fn is_locale_available_libc(locale: &str) -> bool {
        let Ok(cstr) = CString::new(locale) else {
            return false;
        };
        // SAFETY: `cstr` is a valid NUL-terminated locale name; `newlocale` with
        // null base allocates a standalone `locale_t` which we immediately free.
        let loc =
            unsafe { libc::newlocale(libc::LC_ALL_MASK, cstr.as_ptr(), std::ptr::null_mut()) };
        if loc.is_null() {
            false
        } else {
            // SAFETY: `loc` is a valid non-null handle returned by `newlocale`.
            unsafe { libc::freelocale(loc) };
            true
        }
    }

    fn set_pty_winsize(fd: RawFd, cols: u16, rows: u16) -> Result<(), SessionError> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `fd` is a valid PTY fd and `ws` matches `struct winsize`.
        let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
        if rc == 0 {
            Ok(())
        } else {
            Err(SessionError::Pty(format!(
                "TIOCSWINSZ failed: {}",
                io::Error::last_os_error()
            )))
        }
    }

    pub(crate) fn signal_direct_pid(pid: u32, signal: i32) -> Result<(), SessionError> {
        let pid_t = libc::pid_t::try_from(pid)
            .map_err(|_| SessionError::Pty(format!("pid {pid} out of range")))?;
        // SAFETY: Sending signal directly to the managed supervisor PID.
        let rc = unsafe { libc::kill(pid_t, signal) };
        if rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(SessionError::Pty(format!(
            "kill({pid}, {signal}) failed: {}",
            io::Error::last_os_error()
        )))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open_pid_mnt_ns_fd(pid: u32) -> Result<OwnedFd, SessionError> {
        open_ns_fd(pid, "mnt")
    }

    pub(crate) fn signal_process_group(pid: u32, signal: i32) -> Result<(), SessionError> {
        let pid_t = libc::pid_t::try_from(pid)
            .map_err(|_| SessionError::Pty(format!("pid {pid} out of range")))?;
        // SAFETY: Sending signal to the child's session process group (`-pid`).
        let rc = unsafe { libc::kill(-pid_t, signal) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            // Fall back to direct PID in case process group changed or already exited.
            // SAFETY: Direct kill(pid, signal).
            let rc2 = unsafe { libc::kill(pid_t, signal) };
            if rc2 == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(SessionError::Pty(format!(
                "kill({pid}, {signal}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Err(SessionError::Pty(format!(
            "kill(-{pid}, {signal}) failed: {err}"
        )))
    }

    fn open_pty_pair(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd), SessionError> {
        // SAFETY: POSIX PTY allocation sequence.
        let master_raw =
            unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_raw < 0 {
            return Err(SessionError::Pty(format!(
                "posix_openpt failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `master_raw` is a newly opened valid fd.
        let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };

        // SAFETY: `master_fd` is open.
        if unsafe { libc::grantpt(master_fd.as_raw_fd()) } != 0 {
            return Err(SessionError::Pty(format!(
                "grantpt failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `master_fd` is open.
        if unsafe { libc::unlockpt(master_fd.as_raw_fd()) } != 0 {
            return Err(SessionError::Pty(format!(
                "unlockpt failed: {}",
                io::Error::last_os_error()
            )));
        }

        #[cfg(target_os = "linux")]
        let slave_name = {
            let mut buf = [0u8; 256];
            // SAFETY: `ptsname_r` writes a NUL-terminated path into `buf`.
            let rc = unsafe {
                libc::ptsname_r(master_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
            };
            if rc != 0 {
                return Err(SessionError::Pty(format!(
                    "ptsname_r failed: {}",
                    io::Error::from_raw_os_error(rc)
                )));
            }
            let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            CString::new(&buf[..nul_pos])
                .map_err(|_| SessionError::Pty("invalid slave pty path".to_string()))?
        };

        #[cfg(not(target_os = "linux"))]
        let slave_name = {
            // SAFETY: `ptsname` returns a NUL-terminated path string.
            let ptr = unsafe { libc::ptsname(master_fd.as_raw_fd()) };
            if ptr.is_null() {
                return Err(SessionError::Pty(format!(
                    "ptsname failed: {}",
                    io::Error::last_os_error()
                )));
            }
            // SAFETY: `ptr` is non-null and NUL-terminated.
            unsafe { std::ffi::CStr::from_ptr(ptr) }.to_owned()
        };

        // SAFETY: Opening the allocated slave PTY path.
        let slave_raw = unsafe {
            libc::open(
                slave_name.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if slave_raw < 0 {
            return Err(SessionError::Pty(format!(
                "open slave pty failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `slave_raw` is a newly opened valid fd.
        let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        set_pty_winsize(master_fd.as_raw_fd(), cols, rows)?;

        // Configure master fd as non-blocking for Tokio `AsyncFd`.
        // SAFETY: Valid `fcntl` calls on `master_fd`.
        let flags = unsafe { libc::fcntl(master_fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(SessionError::Pty(format!(
                "fcntl(F_GETFL) failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: Valid `fcntl` call on `master_fd`.
        if unsafe {
            libc::fcntl(
                master_fd.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        } < 0
        {
            return Err(SessionError::Pty(format!(
                "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
                io::Error::last_os_error()
            )));
        }

        Ok((master_fd, slave_fd))
    }

    fn dup_fd(fd: RawFd) -> Result<OwnedFd, SessionError> {
        // Duplicate with `F_DUPFD_CLOEXEC` (starting at fd >= 3) so concurrent
        // `fork+exec` calls in sibling sessions/tests never inherit this slave
        // PTY fd, while `Stdio::from` still dup2s it onto 0/1/2 cleanly.
        // SAFETY: `fd` is an open file descriptor.
        let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duped < 0 {
            return Err(SessionError::Pty(format!(
                "fcntl(F_DUPFD_CLOEXEC) failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `duped` is a newly duplicated valid fd.
        Ok(unsafe { OwnedFd::from_raw_fd(duped) })
    }

    #[cfg(target_os = "linux")]
    struct PreExecNsBind {
        source: CString,
        target: CString,
        read_only: bool,
    }

    #[cfg(target_os = "linux")]
    struct PreExecLinuxNs {
        root_c: CString,
        staging_root_c: CString,
        binds: Vec<PreExecNsBind>,
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_session_process(
        argv: &[String],
        env: &BTreeMap<String, String>,
        cwd: &Path,
        use_pipes: bool,
        cols: u16,
        rows: u16,
        namespace_mode: NamespaceMode,
        sessions_base_dir: &Path,
        paths: &SessionPaths,
        read_only_workspace: bool,
        dev_uid: u32,
        dev_gid: u32,
    ) -> Result<(u32, SessionIo, Option<StartGate>, Child), SessionError> {
        let _ = read_only_workspace;
        let pty_fds = if use_pipes {
            None
        } else {
            let (master_fd, slave_fd) = open_pty_pair(cols, rows)?;
            let stdin_fd = dup_fd(slave_fd.as_raw_fd())?;
            let stdout_fd = dup_fd(slave_fd.as_raw_fd())?;
            let stderr_fd = dup_fd(slave_fd.as_raw_fd())?;
            Some((master_fd, slave_fd, stdin_fd, stdout_fd, stderr_fd))
        };

        #[cfg(target_os = "linux")]
        let (linux_ns, gate_pipe, spec_pipe, current_exe) = if namespace_mode
            == NamespaceMode::LinuxKernel
        {
            let mk_c = |p: &Path| {
                CString::new(p.as_os_str().as_bytes())
                    .map_err(|_| SessionError::Spawn("path contains interior NUL".to_string()))
            };
            // Pre-allocate ALL CStrings BEFORE `fork` so `pre_exec` performs
            // ZERO heap allocations (strictly async-signal-safe).
            // NOTE: Do NOT bind-mount `/workspace` here — `berth-sshfs` mounts FUSE
            // directly onto `/workspace` inside this session's private `CLONE_NEWNS`
            // so `/proc/self/mountinfo` never shows an underlying tmpfs/staging path.
            let mut binds = vec![
                PreExecNsBind {
                    source: mk_c(&paths.sys_state_dir)?,
                    target: CString::new(GUEST_SYS_STATE_DIR).expect("valid cstr"),
                    read_only: true,
                },
                PreExecNsBind {
                    source: mk_c(&paths.inbox_dir)?,
                    target: CString::new(GUEST_INBOX_DIR).expect("valid cstr"),
                    read_only: false,
                },
                PreExecNsBind {
                    source: mk_c(&paths.workstation_dir)?,
                    target: CString::new(GUEST_WORKSTATION_MNT_DIR).expect("valid cstr"),
                    read_only: false,
                },
            ];
            if let (Some(phantom_dir), Some(mount_rel)) = (
                paths.session_phantom_dir.as_ref(),
                paths.session_phantom_mount_relpath.as_deref(),
            ) {
                let target_path = PathBuf::from(super::GUEST_HOME_DIR).join(mount_rel);
                binds.push(PreExecNsBind {
                    source: mk_c(phantom_dir)?,
                    target: mk_c(&target_path)?,
                    read_only: false,
                });
            }
            let ns = PreExecLinuxNs {
                root_c: CString::new("/").expect("valid cstr"),
                staging_root_c: mk_c(sessions_base_dir)?,
                binds,
            };
            let (gate_rd, gate_wr) = open_cloexec_pipe().map_err(|e| {
                SessionError::Spawn(format!("failed to create start-gate pipe: {e}"))
            })?;
            let spec_payload = serde_json::to_vec(&SessionLaunchSpec {
                cwd: cwd.to_string_lossy().into_owned(),
                uid: dev_uid,
                gid: dev_gid,
                use_pipes,
                argv: argv.to_vec(),
                env: env.clone(),
            })
            .map_err(|e| SessionError::Spawn(format!("failed to encode launch spec: {e}")))?;
            // Use an anonymous seekable memfd (never blocks on Linux pipe buffer limits).
            let spec_name = CString::new("spec").expect("valid cstr");
            let spec_raw_fd = unsafe { libc::memfd_create(spec_name.as_ptr(), libc::MFD_CLOEXEC) };
            if spec_raw_fd < 0 {
                return Err(SessionError::Spawn(format!(
                    "failed to create launch-spec memfd: {}",
                    io::Error::last_os_error()
                )));
            }
            // SAFETY: `memfd_create` returned a freshly owned valid file descriptor.
            let mut spec_file = unsafe { std::fs::File::from_raw_fd(spec_raw_fd) };
            spec_file.write_all(&spec_payload).map_err(|e| {
                SessionError::Spawn(format!("failed to write launch spec memfd: {e}"))
            })?;
            use std::io::Seek as _;
            spec_file.seek(io::SeekFrom::Start(0)).map_err(|e| {
                SessionError::Spawn(format!("failed to rewind launch spec memfd: {e}"))
            })?;
            let spec_rd = OwnedFd::from(spec_file);
            let exe = std::env::current_exe().map_err(|e| {
                SessionError::Spawn(format!("failed to resolve current_exe for trampoline: {e}"))
            })?;
            (Some(ns), Some((gate_rd, gate_wr)), Some(spec_rd), Some(exe))
        } else {
            (None, None, None, None)
        };
        #[cfg(not(target_os = "linux"))]
        let _ = (namespace_mode, sessions_base_dir, paths, dev_uid, dev_gid);

        // Pre-allocate chdir target CString BEFORE fork so `pre_exec` performs
        // ZERO heap allocations (strictly async-signal-safe!).
        #[cfg(target_os = "linux")]
        let pre_exec_cwd_c = if gate_pipe.is_some() {
            CString::new("/").expect("valid cstr")
        } else {
            CString::new(cwd.as_os_str().as_bytes())
                .map_err(|_| SessionError::Spawn("cwd contains interior NUL".to_string()))?
        };
        #[cfg(not(target_os = "linux"))]
        let pre_exec_cwd_c = CString::new(cwd.as_os_str().as_bytes())
            .map_err(|_| SessionError::Spawn("cwd contains interior NUL".to_string()))?;

        #[cfg(target_os = "linux")]
        let (gate_rd_raw, gate_rd_owner, start_gate) = match gate_pipe {
            Some((rd, wr)) => (
                Some(rd.as_raw_fd()),
                Some(rd),
                Some(StartGate { write_fd: wr }),
            ),
            None => (None, None, None),
        };
        #[cfg(target_os = "linux")]
        let (spec_rd_raw, spec_rd_owner) = match spec_pipe {
            Some(rd) => (Some(rd.as_raw_fd()), Some(rd)),
            None => (None, None),
        };
        #[cfg(not(target_os = "linux"))]
        let start_gate: Option<StartGate> = None;

        // In LinuxKernel mode, invoke `/sbin/init` with ZERO CLI arguments and
        // ZERO untrusted user env vars so `/proc/1/cmdline` is cleanly `/sbin/init`
        // and the root supervisor never inherits user loader/env overrides.
        #[cfg(target_os = "linux")]
        let mut cmd = if let (Some(exe), Some(g_raw), Some(s_raw)) =
            (&current_exe, gate_rd_raw, spec_rd_raw)
        {
            let mut c = Command::new(exe);
            c.env_clear();
            c.env(INIT_GATE_FD_ENV, g_raw.to_string());
            c.env(INIT_SPEC_FD_ENV, s_raw.to_string());
            c
        } else {
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..]);
            c.env_clear();
            c.envs(env);
            c
        };
        #[cfg(not(target_os = "linux"))]
        let mut cmd = {
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..]);
            c.env_clear();
            c.envs(env);
            c
        };

        let (master_fd_opt, slave_fd_opt) = match pty_fds {
            Some((master_fd, slave_fd, stdin_fd, stdout_fd, stderr_fd)) => {
                cmd.stdin(Stdio::from(stdin_fd));
                cmd.stdout(Stdio::from(stdout_fd));
                cmd.stderr(Stdio::from(stderr_fd));
                (Some(master_fd), Some(slave_fd))
            }
            None => {
                cmd.stdin(Stdio::piped());
                cmd.stdout(Stdio::piped());
                cmd.stderr(Stdio::piped());
                (None, None)
            }
        };

        // SAFETY: Inside `pre_exec`, only async-signal-safe syscalls are called
        // using pre-allocated CStrings.
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                if let Some(ns) = &linux_ns {
                    // Enter private mount, network, and armed PID namespaces.
                    // `setsid()`, `TIOCSCTTY`, `/proc` mount, and privilege drop
                    // happen inside the forked PID 1 / PID 2 hierarchy once GO arrives.
                    if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWPID)
                        < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::mount(
                        std::ptr::null(),
                        ns.root_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    for bind in &ns.binds {
                        if libc::mount(
                            bind.source.as_ptr(),
                            bind.target.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND,
                            std::ptr::null(),
                        ) < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                        if bind.read_only {
                            let ro_flags = libc::MS_BIND
                                | libc::MS_REMOUNT
                                | libc::MS_RDONLY
                                | libc::MS_NOSUID
                                | libc::MS_NODEV
                                | libc::MS_NOEXEC;
                            if libc::mount(
                                std::ptr::null(),
                                bind.target.as_ptr(),
                                std::ptr::null(),
                                ro_flags,
                                std::ptr::null(),
                            ) < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                        }
                    }
                    // Detach the staging root inside THIS session's private mount
                    // namespace so sibling staging tmpfs mounts never appear in
                    // `/proc/self/mountinfo` and are never pinned by this session.
                    if libc::umount2(ns.staging_root_c.as_ptr(), libc::MNT_DETACH) < 0 {
                        let err = io::Error::last_os_error();
                        if !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
                            return Err(err);
                        }
                    }

                    if let Some(rd_raw) = gate_rd_raw
                        && libc::fcntl(rd_raw, libc::F_SETFD, 0) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if let Some(rd_raw) = spec_rd_raw
                        && libc::fcntl(rd_raw, libc::F_SETFD, 0) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::chdir(pre_exec_cwd_c.as_ptr()) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok(());
                }

                // Simulated / non-Linux fallback path: directly become session leader.
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if !use_pipes && libc::ioctl(0, libc::TIOCSCTTY as libc::Ioctl, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::chdir(pre_exec_cwd_c.as_ptr()) < 0 {
                    return Err(io::Error::last_os_error());
                }

                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| SessionError::Spawn(format!("failed to spawn {}: {e}", argv[0])))?;

        // Close parent's copies of slave PTY and inherited pipe read ends immediately.
        drop(slave_fd_opt);
        #[cfg(target_os = "linux")]
        {
            drop(gate_rd_owner);
            drop(spec_rd_owner);
        }

        let pid = child.id().unwrap_or(0);
        let session_io =
            match master_fd_opt {
                Some(master_fd) => {
                    // SAFETY: `master_fd` is a uniquely owned, valid, non-blocking PTY master fd.
                    let async_fd = unsafe { AsyncFd::register(master_fd) }.map_err(|e| {
                        SessionError::Pty(format!("AsyncFd registration failed: {e}"))
                    })?;
                    SessionIo::Pty(PtyMaster { async_fd })
                }
                None => {
                    let stdin = child.stdin.take().ok_or_else(|| {
                        SessionError::Spawn("missing piped child stdin".to_string())
                    })?;
                    let stdout = child.stdout.take().ok_or_else(|| {
                        SessionError::Spawn("missing piped child stdout".to_string())
                    })?;
                    let stderr = child.stderr.take().ok_or_else(|| {
                        SessionError::Spawn("missing piped child stderr".to_string())
                    })?;
                    SessionIo::Pipes(ExecPipes {
                        stdin,
                        stdout,
                        stderr,
                    })
                }
            };

        Ok((pid, session_io, start_gate, child))
    }

    /// Opens a Linux `/dev/net/tun` L2 Ethernet TAP interface (`IFF_TAP | IFF_NO_PI`)
    /// inside the current network namespace (named `eth0`, `ARPHRD_ETHER`).
    #[cfg(target_os = "linux")]
    fn open_linux_tun(ifname: &str) -> Result<OwnedFd, SessionError> {
        #[repr(C)]
        struct IfReq {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_flags: libc::c_short,
            _pad: [u8; 22],
        }
        // Linux `_IOW('T', 202, int)` = 0x400454CA.
        const TUNSETIFF: libc::Ioctl = 0x4004_54CA_u32 as libc::Ioctl;
        const IFF_TAP: libc::c_short = 0x0002;
        const IFF_NO_PI: libc::c_short = 0x1000;

        if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
            return Err(SessionError::Pty(format!(
                "invalid interface name: {ifname}"
            )));
        }
        let dev_tun = CString::new("/dev/net/tun").expect("valid cstr");
        // SAFETY: Opening `/dev/net/tun`.
        let raw_fd = unsafe {
            libc::open(
                dev_tun.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(SessionError::Pty(format!(
                "open /dev/net/tun failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw_fd` is a newly opened valid fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut req = IfReq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: IFF_TAP | IFF_NO_PI,
            _pad: [0; 22],
        };
        for (dst, &src) in req.ifr_name.iter_mut().zip(ifname.as_bytes()) {
            *dst = src as libc::c_char;
        }
        // SAFETY: `fd` is `/dev/net/tun` and `req` matches `struct ifreq`.
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &mut req) } < 0 {
            return Err(SessionError::Pty(format!(
                "TUNSETIFF({ifname}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(fd)
    }

    /// Enters the child session's `/proc/<pid>/ns/net` on a dedicated short-lived
    /// OS thread, verifies namespace isolation, allocates L2 Ethernet `eth0`
    /// (`IFF_TAP`), assigns a standard unicast MAC + `ipv4_cidr` + `mtu` +
    /// default route via `10.200.0.1` + permanent L2 neighbour entries for
    /// `10.200.0.1` and `10.200.0.10`, verifies `UP,LOWER_UP`, optionally binds
    /// `127.0.0.1:<gateway_loopback_port>`, and returns `(tap_fd, gateway_listener)`.
    #[cfg(target_os = "linux")]
    pub(crate) fn open_tun_in_pid_netns(
        pid: u32,
        ifname: &str,
        ipv4_cidr: &str,
        mtu: u32,
        gateway_loopback_port: u16,
    ) -> Result<(OwnedFd, Option<std::net::TcpListener>), SessionError> {
        use std::os::unix::fs::MetadataExt;

        let ifname = ifname.to_string();
        let ipv4_cidr = ipv4_cidr.to_string();
        std::thread::spawn(move || {
            let self_net_meta = std::fs::metadata("/proc/self/ns/net").map_err(|e| {
                SessionError::NetSetup(format!("stat /proc/self/ns/net failed: {e}"))
            })?;
            let child_ns_str = format!("/proc/{pid}/ns/net");
            let child_net_meta = std::fs::metadata(&child_ns_str)
                .map_err(|e| SessionError::NetSetup(format!("stat {child_ns_str} failed: {e}")))?;
            if self_net_meta.ino() == child_net_meta.ino()
                && self_net_meta.dev() == child_net_meta.dev()
            {
                return Err(SessionError::NetSetup(format!(
                    "child pid {pid} shares host network namespace; refusing to configure {ifname}"
                )));
            }

            let ns_path = CString::new(child_ns_str.as_str())
                .map_err(|_| SessionError::NetSetup("invalid netns path".to_string()))?;
            // SAFETY: Opening `/proc/<pid>/ns/net` read-only.
            let ns_raw = unsafe { libc::open(ns_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if ns_raw < 0 {
                return Err(SessionError::NetSetup(format!(
                    "open {child_ns_str} failed: {}",
                    io::Error::last_os_error()
                )));
            }
            // SAFETY: `ns_raw` is a valid opened fd.
            let ns_fd = unsafe { OwnedFd::from_raw_fd(ns_raw) };

            // SAFETY: Entering child's network namespace on this dedicated worker thread only.
            if unsafe { libc::setns(ns_fd.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
                return Err(SessionError::NetSetup(format!(
                    "setns(CLONE_NEWNET) failed: {}",
                    io::Error::last_os_error()
                )));
            }

            let tun_fd =
                open_linux_tun(&ifname).map_err(|e| SessionError::NetSetup(e.to_string()))?;

            run_checked_ip(&["link", "set", "dev", "lo", "up"])?;
            run_checked_ip(&["link", "set", "dev", &ifname, "address", SESSION_GUEST_MAC])?;
            run_checked_ip(&["addr", "add", &ipv4_cidr, "dev", &ifname])?;
            let mtu_str = mtu.to_string();
            run_checked_ip(&["link", "set", "dev", &ifname, "mtu", &mtu_str, "up"])?;
            run_checked_ip(&[
                "route",
                "add",
                "default",
                "via",
                SESSION_TUN_GATEWAY_IPV4,
                "dev",
                &ifname,
            ])?;
            // Install permanent L2 neighbour entries for both on-link virtual endpoints
            // (`10.200.0.1` router/DNS and `10.200.0.10` workstation SSH) so the kernel
            // transmits IPv4 frames immediately without requiring a userspace ARP daemon.
            for peer_ip in [SESSION_TUN_GATEWAY_IPV4, SESSION_SSHFS_HOST] {
                run_checked_ip(&[
                    "neigh",
                    "replace",
                    peer_ip,
                    "lladdr",
                    SESSION_GATEWAY_MAC,
                    "nud",
                    "permanent",
                    "dev",
                    &ifname,
                ])?;
            }

            verify_tun_interface_ready(&ifname, &ipv4_cidr)?;

            let gateway_listener = if gateway_loopback_port > 0 {
                let listener = std::net::TcpListener::bind(("127.0.0.1", gateway_loopback_port))
                    .map_err(|e| {
                        SessionError::NetSetup(format!(
                            "failed to bind loopback gateway 127.0.0.1:{gateway_loopback_port} in session netns: {e}"
                        ))
                    })?;
                listener.set_nonblocking(true).map_err(|e| {
                    SessionError::NetSetup(format!(
                        "failed to set nonblocking on loopback gateway listener: {e}"
                    ))
                })?;
                Some(listener)
            } else {
                None
            };

            Ok((tun_fd, gateway_listener))
        })
        .join()
        .map_err(|_| SessionError::NetSetup("netns interface helper thread panicked".to_string()))?
    }

    #[cfg(target_os = "linux")]
    fn resolve_ip_tool() -> &'static str {
        for candidate in ["/sbin/ip", "/usr/sbin/ip", "/usr/bin/ip", "/bin/ip"] {
            if Path::new(candidate).exists() {
                return candidate;
            }
        }
        "ip"
    }

    #[cfg(target_os = "linux")]
    fn run_checked_ip(args: &[&str]) -> Result<(), SessionError> {
        let out = std::process::Command::new(resolve_ip_tool())
            .args(args)
            .output()
            .map_err(|e| SessionError::NetSetup(format!("failed to execute `ip {args:?}`: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(SessionError::NetSetup(format!(
                "`ip {}` failed ({}): {}",
                args.join(" "),
                out.status,
                stderr.trim()
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_tun_interface_ready(ifname: &str, ipv4_cidr: &str) -> Result<(), SessionError> {
        let ip_bin = resolve_ip_tool();
        let out = std::process::Command::new(ip_bin)
            .args(["-o", "-4", "addr", "show", "dev", ifname])
            .output()
            .map_err(|e| {
                SessionError::NetSetup(format!("failed to verify `{ifname}` address: {e}"))
            })?;
        if !out.status.success() {
            return Err(SessionError::NetSetup(format!(
                "`ip addr show dev {ifname}` failed ({})",
                out.status
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.contains(ipv4_cidr) {
            return Err(SessionError::NetSetup(format!(
                "interface `{ifname}` missing expected address {ipv4_cidr} (got: {})",
                stdout.trim()
            )));
        }

        let link_out = std::process::Command::new(ip_bin)
            .args(["-o", "link", "show", "dev", ifname])
            .output()
            .map_err(|e| {
                SessionError::NetSetup(format!("failed to verify `{ifname}` link state: {e}"))
            })?;
        if !link_out.status.success() {
            return Err(SessionError::NetSetup(format!(
                "`ip link show dev {ifname}` failed ({})",
                link_out.status
            )));
        }
        let link_stdout = String::from_utf8_lossy(&link_out.stdout);
        if !link_stdout.contains("UP") || !link_stdout.contains("LOWER_UP") {
            return Err(SessionError::NetSetup(format!(
                "interface `{ifname}` is not UP+LOWER_UP (got: {})",
                link_stdout.trim()
            )));
        }
        Ok(())
    }

    /// Spawns a bidirectional async L2-Ethernet <-> L3-IPv4 packet pump between a
    /// session's `eth0` TAP fd and its raw-IPv4 [`super::SessionNetEndpoint`],
    /// awaiting pump task readiness before returning.
    #[cfg(target_os = "linux")]
    pub(crate) async fn spawn_linux_tun_pump(
        session_id: String,
        tun_fd: OwnedFd,
        mut endpoint: super::SessionNetEndpoint,
    ) -> Result<tokio::task::JoinHandle<()>, SessionError> {
        // SAFETY: `tun_fd` is a uniquely owned, valid, non-blocking `/dev/net/tun` TAP fd.
        let async_fd =
            Arc::new(unsafe { AsyncFd::register(tun_fd) }.map_err(|e| {
                SessionError::NetSetup(format!("tap AsyncFd register failed: {e}"))
            })?);

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let rx_fd = Arc::clone(&async_fd);
        let tx_fd = async_fd;
        let handle = tokio::spawn(async move {
            let sid_r = session_id.clone();
            let tun_to_host = async move {
                let mut buf = vec![0u8; 65_536];
                loop {
                    let Ok(mut guard) = rx_fd.readable().await else {
                        break;
                    };
                    // SAFETY: `buf` is valid writable memory and fd is open.
                    let rc = unsafe {
                        libc::read(rx_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                    };
                    if rc > 0 {
                        // Extract validated IPv4 packet from L2 Ethernet frame (trimming
                        // trailing Ethernet padding; dropping non-IPv4 frames like IPv6 RS).
                        if let Some(ipv4) = extract_ipv4_from_ethernet(&buf[..rc as usize]) {
                            let pkt = Bytes::copy_from_slice(ipv4);
                            if endpoint.tx_to_host.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        continue;
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                        continue;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                debug!(session_id = %sid_r, "eth0 -> NetFrame loop ended");
            };

            let sid_w = session_id;
            let host_to_tun = async move {
                while let Some(pkt) = endpoint.rx_from_host.recv().await {
                    let frame = wrap_ipv4_in_ethernet(
                        &pkt,
                        &SESSION_GUEST_MAC_BYTES,
                        &SESSION_GATEWAY_MAC_BYTES,
                    );
                    loop {
                        let Ok(mut guard) = tx_fd.writable().await else {
                            return;
                        };
                        // SAFETY: `frame` is valid readable memory and fd is open.
                        let rc = unsafe {
                            libc::write(tx_fd.as_raw_fd(), frame.as_ptr().cast(), frame.len())
                        };
                        if rc >= 0 {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::WouldBlock {
                            guard.clear_ready();
                            continue;
                        }
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return;
                    }
                }
                debug!(session_id = %sid_w, "NetFrame -> eth0 loop ended");
            };

            let _ = ready_tx.send(());
            tokio::select! {
                () = tun_to_host => {}
                () = host_to_tun => {}
            }
        });

        match tokio::time::timeout(Duration::from_secs(5), ready_rx).await {
            Ok(Ok(())) => Ok(handle),
            Ok(Err(_)) => {
                handle.abort();
                Err(SessionError::NetSetup(
                    "eth0 pump task exited before signaling ready".to_string(),
                ))
            }
            Err(_) => {
                handle.abort();
                Err(SessionError::NetSetup(
                    "timed out waiting for eth0 pump task readiness".to_string(),
                ))
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn open_cloexec_pipe() -> Result<(OwnedFd, OwnedFd), SessionError> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array for pipe2(2).
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(SessionError::MountRunner(format!(
                "pipe2 failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: Both descriptors are newly created valid fds.
        unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
    }

    #[cfg(target_os = "linux")]
    fn open_ns_fd(pid: u32, ns_name: &str) -> Result<OwnedFd, SessionError> {
        let path_str = format!("/proc/{pid}/ns/{ns_name}");
        let path_c = CString::new(path_str.as_str())
            .map_err(|_| SessionError::MountRunner("invalid ns path".to_string()))?;
        // SAFETY: Opening `/proc/<pid>/ns/<ns_name>` read-only with O_CLOEXEC.
        let raw = unsafe { libc::open(path_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(SessionError::MountRunner(format!(
                "open {path_str} failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw` is a newly opened valid fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    #[cfg(target_os = "linux")]
    fn wait_for_ready_line(read_fd: RawFd, timeout: Duration) -> Result<(), SessionError> {
        let deadline = Instant::now() + timeout;
        let mut buf = Vec::with_capacity(64);
        let mut tmp = [0u8; 128];

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(SessionError::MountRunner(format!(
                    "timed out after {}ms waiting for sshfs --notify-ready-fd",
                    timeout.as_millis()
                )));
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .min(i32::MAX as u128) as libc::c_int;

            let mut pfd = libc::pollfd {
                fd: read_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: Valid single pollfd struct pointing at open pipe read end.
            let prc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(SessionError::MountRunner(format!(
                    "poll on sshfs ready-fd failed: {err}"
                )));
            }
            if prc == 0 {
                return Err(SessionError::MountRunner(format!(
                    "timed out after {}ms waiting for sshfs --notify-ready-fd",
                    timeout.as_millis()
                )));
            }

            // SAFETY: `tmp` is valid writable memory and `read_fd` is open.
            let n = unsafe { libc::read(read_fd, tmp.as_mut_ptr().cast(), tmp.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(SessionError::MountRunner(format!(
                    "read on sshfs ready-fd failed: {err}"
                )));
            }
            if n == 0 {
                let text = String::from_utf8_lossy(&buf);
                if text.trim() == "READY" {
                    return Ok(());
                }
                return Err(SessionError::MountRunner(format!(
                    "sshfs closed ready-fd before signaling READY (received: {:?})",
                    text.trim()
                )));
            }

            let take = (n as usize).min(1024usize.saturating_sub(buf.len()));
            buf.extend_from_slice(&tmp[..take]);
            let text = String::from_utf8_lossy(&buf);
            if text.lines().any(|line| line.trim() == "READY") {
                return Ok(());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_sshfs_and_wait_ready(
        sshfs_bin: &Path,
        remote_spec: &str,
        mount_point: &Path,
        remote_port: u16,
        identity_path: &Path,
        host_pubkey_path: &Path,
        read_only: bool,
        dev_uid: u32,
        dev_gid: u32,
        namespace_pid: Option<u32>,
        ready_timeout: Duration,
    ) -> Result<std::process::Child, SessionError> {
        let (ready_read_fd, ready_write_fd) = open_cloexec_pipe()?;
        let ready_write_raw = ready_write_fd.as_raw_fd();

        let ns_fds = if let Some(ns_pid) = namespace_pid {
            if ns_pid == 0 {
                return Err(SessionError::MountRunner(
                    "invalid session namespace pid 0".to_string(),
                ));
            }
            let net_fd = open_ns_fd(ns_pid, "net")?;
            let mnt_fd = open_ns_fd(ns_pid, "mnt")?;
            Some((net_fd, mnt_fd))
        } else {
            None
        };
        let net_ns_raw = ns_fds.as_ref().map(|(n, _)| n.as_raw_fd());
        let mnt_ns_raw = ns_fds.as_ref().map(|(_, m)| m.as_raw_fd());

        let mut opts = format!("uid={dev_uid},gid={dev_gid},allow_other,default_permissions");
        if read_only {
            opts.push_str(",ro");
        }

        let mut cmd = std::process::Command::new(sshfs_bin);
        cmd.arg(remote_spec)
            .arg(mount_point)
            .arg("-f")
            .arg("-p")
            .arg(remote_port.to_string())
            .arg("--identity")
            .arg(identity_path)
            .arg("--host-pubkey")
            .arg(host_pubkey_path)
            .arg("--notify-ready-fd")
            .arg(ready_write_raw.to_string());
        if read_only {
            cmd.arg("--read-only");
        }
        cmd.arg("-o")
            .arg(opts)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: Only async-signal-safe syscalls (`setns`, `fcntl`) execute inside `pre_exec`.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(net_fd) = net_ns_raw
                    && libc::setns(net_fd, libc::CLONE_NEWNET) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(mnt_fd) = mnt_ns_raw
                    && libc::setns(mnt_fd, libc::CLONE_NEWNS) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                // Inherit the ready pipe write-end across exec while keeping all
                // other descriptors (including ready_read_fd and ns fds) CLOEXEC.
                if libc::fcntl(ready_write_raw, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = {
            let registry = global_pid_registry();
            let _spawn_guard = registry.lock_spawn();
            let child = cmd.spawn().map_err(|e| {
                SessionError::MountRunner(format!("failed to spawn {}: {e}", sshfs_bin.display()))
            })?;
            drop(registry.register_locked(child.id()));
            child
        };

        // Close parent's write end & ns fds immediately so early child exit triggers EOF on read_fd.
        drop(ready_write_fd);
        drop(ns_fds);

        if let Err(err) = wait_for_ready_line(ready_read_fd.as_raw_fd(), ready_timeout) {
            terminate_and_reap_child(&mut child);
            return Err(err);
        }

        Ok(child)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn terminate_and_reap_child(child: &mut std::process::Child) {
        let pid = child.id();
        let registry = global_pid_registry();
        if registry.peek_reaped_status(pid).is_none() && child.try_wait().ok().flatten().is_none() {
            if let Ok(pid_t) = libc::pid_t::try_from(pid) {
                // SAFETY: Sending SIGTERM to owned sshfs daemon PID.
                unsafe {
                    libc::kill(pid_t, libc::SIGTERM);
                }
            }
            for _ in 0..15 {
                if registry.peek_reaped_status(pid).is_some()
                    || child.try_wait().ok().flatten().is_some()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if registry.peek_reaped_status(pid).is_none()
                && child.try_wait().ok().flatten().is_none()
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        registry.unregister(pid);
    }

    #[cfg(target_os = "linux")]
    fn is_fuse_transport_errno(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EIO | libc::ENOTCONN | libc::ECONNABORTED | libc::ESTALE | libc::ESHUTDOWN)
        )
    }

    #[cfg(target_os = "linux")]
    fn run_fuse_barrier_in_current_ns(
        mount_point: &Path,
        phase: BarrierPhase,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
    ) -> Result<(), SessionError> {
        let mp_c = CString::new(mount_point.as_os_str().as_bytes()).map_err(|_| {
            SessionError::MountRunner("mount_point contains interior NUL".to_string())
        })?;
        // Open the mounted FUSE root directory to verify the FUSE superblock is alive.
        // SAFETY: `mp_c` is a valid NUL-terminated path.
        let dir_raw = unsafe {
            libc::open(
                mp_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir_raw < 0 {
            return Err(SessionError::MountRunner(format!(
                "open mounted root {} failed during {phase:?}: {}",
                mount_point.display(),
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `dir_raw` is a newly opened valid directory fd.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

        match phase {
            BarrierPhase::PreDrain => {
                // Flush dirty pages / pending writes on the live FUSE superblock.
                // SAFETY: `dir_fd` is a valid open directory fd on the FUSE mount.
                if unsafe { libc::syncfs(dir_fd.as_raw_fd()) } < 0 {
                    return Err(SessionError::MountRunner(format!(
                        "syncfs({}) failed during PreDrain: {}",
                        mount_point.display(),
                        io::Error::last_os_error()
                    )));
                }
                for rel in changed_paths {
                    let target = mount_point.join(rel);
                    let target_c = CString::new(target.as_os_str().as_bytes()).map_err(|_| {
                        SessionError::MountRunner("changed path contains interior NUL".to_string())
                    })?;
                    // Opening and closing triggers `FUSE_FLUSH` -> `write_barrier.wait_drained()`.
                    // SAFETY: `target_c` is a valid NUL-terminated path.
                    let fd_raw = unsafe {
                        libc::open(
                            target_c.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd_raw < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::NotFound {
                            continue;
                        }
                        if is_fuse_transport_errno(&err) {
                            return Err(SessionError::MountRunner(format!(
                                "FUSE transport error draining {}: {err}",
                                target.display()
                            )));
                        }
                        continue;
                    }
                    // SAFETY: `fd_raw` is a newly opened valid fd.
                    let file_fd = unsafe { OwnedFd::from_raw_fd(fd_raw) };
                    // SAFETY: `file_fd` is open.
                    if unsafe { libc::fsync(file_fd.as_raw_fd()) } < 0 {
                        let err = io::Error::last_os_error();
                        if is_fuse_transport_errno(&err) {
                            return Err(SessionError::MountRunner(format!(
                                "FUSE transport error fsyncing {}: {err}",
                                target.display()
                            )));
                        }
                    }
                    drop(file_fd);
                }
            }
            BarrierPhase::PostInvalidate => {
                // Confirm mount root responds to live metadata stat on the FUSE fd.
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                // SAFETY: `dir_fd` is valid and `st` is valid writable memory.
                if unsafe { libc::fstat(dir_fd.as_raw_fd(), st.as_mut_ptr()) } < 0 {
                    return Err(SessionError::MountRunner(format!(
                        "fstat({}) failed during PostInvalidate: {}",
                        mount_point.display(),
                        io::Error::last_os_error()
                    )));
                }
                for rel in changed_paths {
                    let target = mount_point.join(rel);
                    if let Err(err) = std::fs::symlink_metadata(&target)
                        && is_fuse_transport_errno(&err)
                    {
                        return Err(SessionError::MountRunner(format!(
                            "FUSE transport error revalidating {}: {err}",
                            target.display()
                        )));
                    }
                }
                if let Some(sub) = overflow_subtree {
                    let trimmed = sub.trim_end_matches('/');
                    if !trimmed.is_empty() {
                        let target = mount_point.join(trimmed);
                        if let Err(err) = std::fs::symlink_metadata(&target)
                            && is_fuse_transport_errno(&err)
                        {
                            return Err(SessionError::MountRunner(format!(
                                "FUSE transport error revalidating subtree {}: {err}",
                                target.display()
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn execute_linux_fuse_barrier(
        mount_point: &Path,
        namespace_pid: Option<u32>,
        phase: BarrierPhase,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
    ) -> Result<(), SessionError> {
        let Some(ns_pid) = namespace_pid.filter(|&p| p > 0) else {
            return run_fuse_barrier_in_current_ns(
                mount_point,
                phase,
                changed_paths,
                overflow_subtree,
            );
        };
        let mp = mount_point.to_path_buf();
        let paths = changed_paths.to_vec();
        let sub = overflow_subtree.map(str::to_string);
        std::thread::spawn(move || {
            let mnt_fd = open_ns_fd(ns_pid, "mnt")?;
            // SAFETY: Entering session mount namespace on dedicated short-lived thread.
            if unsafe { libc::setns(mnt_fd.as_raw_fd(), libc::CLONE_NEWNS) } < 0 {
                return Err(SessionError::MountRunner(format!(
                    "setns(/proc/{ns_pid}/ns/mnt, CLONE_NEWNS) failed: {}",
                    io::Error::last_os_error()
                )));
            }
            run_fuse_barrier_in_current_ns(&mp, phase, &paths, sub.as_deref())
        })
        .join()
        .map_err(|_| SessionError::MountRunner("FUSE barrier helper thread panicked".to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::MockGuestOsOps;

    fn make_test_manager(
        base: &Path,
    ) -> (
        Arc<SessionManager>,
        Arc<MockGuestOsOps>,
        Arc<MockMountRunner>,
        mpsc::Receiver<SessionExitEvent>,
    ) {
        let os_ops = Arc::new(MockGuestOsOps::new());
        let status_reg = Arc::new(StatusRegistry::new());
        let mountinfo_path = base.join("mountinfo");
        let fuse_wd = Arc::new(FuseWatchdog::new(
            base.join("fusectl"),
            mountinfo_path.clone(),
            os_ops.clone(),
        ));
        let mount_runner = Arc::new(MockMountRunner::new(mountinfo_path));
        let (tx, rx) = mpsc::channel(16);
        let mgr = Arc::new(SessionManager::with_mount_runner(
            base.join("sessions"),
            NamespaceMode::Simulated,
            1000,
            1000,
            os_ops.clone(),
            status_reg,
            fuse_wd,
            mount_runner.clone(),
            tx,
        ));
        (mgr, os_ops, mount_runner, rx)
    }

    fn asset(rel_path: &str, content: &[u8], mode: Option<u32>) -> SyncedAssetFile {
        SyncedAssetFile {
            rel_path: rel_path.to_string(),
            sha256_hex: sha256_hex(content),
            mode,
            data_b64: BASE64_STD.encode(content),
        }
    }

    #[test]
    fn sanitize_guest_env_strips_all_brand_and_secret_variables() {
        let mut req = BTreeMap::new();
        req.insert("BERTH_SESSION_TOKEN".to_string(), "secret".to_string());
        req.insert("berth_home".to_string(), "/run/berth".to_string());
        req.insert("MY_BERTH_FLAG".to_string(), "1".to_string());
        req.insert("SESSION_TOKEN".to_string(), "tok".to_string());
        req.insert("EDITOR".to_string(), "vim".to_string());

        let clean = sanitize_guest_env(&req, "xterm-256color", GUEST_HOME_DIR);
        for key in clean.keys() {
            assert!(
                !contains_forbidden_guest_brand(key),
                "leaked brand env key: {key}"
            );
            assert!(!key.eq_ignore_ascii_case("SESSION_TOKEN"));
        }
        assert_eq!(clean.get("EDITOR").map(String::as_str), Some("vim"));
        assert_eq!(clean.get("HOME").map(String::as_str), Some("/home/dev"));
    }

    #[test]
    fn sanitize_guest_env_validates_locale_and_preserves_tz() {
        let mut req = BTreeMap::new();
        req.insert("LANG".to_string(), "en_SG.UTF-8".to_string());
        req.insert("LC_ALL".to_string(), "en_SG.UTF-8".to_string());
        req.insert("LC_CTYPE".to_string(), "xx_INVALID.UTF-8".to_string());
        req.insert("LC_TIME".to_string(), "C.UTF-8".to_string());
        req.insert("LC_MESSAGES".to_string(), "".to_string());
        req.insert("TZ".to_string(), "Asia/Singapore".to_string());

        let clean = sanitize_guest_env(&req, "xterm-256color", GUEST_HOME_DIR);
        assert_eq!(clean.get("LANG").map(String::as_str), Some("C.UTF-8"));
        assert!(!clean.contains_key("LC_ALL"));
        assert!(!clean.contains_key("LC_CTYPE"));
        assert!(!clean.contains_key("LC_MESSAGES"));
        assert_eq!(clean.get("LC_TIME").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(clean.get("TZ").map(String::as_str), Some("Asia/Singapore"));

        let mut valid_req = BTreeMap::new();
        valid_req.insert("LANG".to_string(), "C.UTF-8".to_string());
        valid_req.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
        let valid_clean = sanitize_guest_env(&valid_req, "xterm-256color", GUEST_HOME_DIR);
        assert_eq!(valid_clean.get("LANG").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(
            valid_clean.get("LC_ALL").map(String::as_str),
            Some("C.UTF-8")
        );
        assert!(is_locale_available("C"));
        assert!(is_locale_available("POSIX"));
        assert!(is_locale_available("C.UTF-8"));
        assert!(!is_locale_available(""));
        assert!(!is_locale_available("en_SG.UTF-8"));
    }

    #[test]
    fn glibc_locale_dir_and_archive_lookup_handles_normalized_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let loc_dir = tmp.path().join("locale");
        fs::create_dir_all(loc_dir.join("C.utf8")).expect("mkdir C.utf8");
        fs::write(loc_dir.join("C.utf8/LC_CTYPE"), b"stub").expect("write LC_CTYPE");

        // Build a minimal valid glibc locale-archive containing `en_US.utf8`.
        let mut archive = Vec::new();
        let magic: u32 = 0xde02_0109;
        let namehash_off: u32 = 56;
        let namehash_size: u32 = 2;
        let string_off: u32 = namehash_off + namehash_size * 12;
        let name_bytes = b"en_US.utf8\0";
        let hdr: [u32; 14] = [
            magic,
            0,
            namehash_off,
            1,
            namehash_size,
            string_off,
            name_bytes.len() as u32,
            name_bytes.len() as u32,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for word in hdr {
            archive.extend_from_slice(&word.to_ne_bytes());
        }
        // Empty slot 0
        archive.extend_from_slice(&[0u8; 12]);
        // Live slot 1 pointing to string_off with non-zero locrec_offset
        archive.extend_from_slice(&1u32.to_ne_bytes());
        archive.extend_from_slice(&string_off.to_ne_bytes());
        archive.extend_from_slice(&128u32.to_ne_bytes());
        archive.extend_from_slice(name_bytes);
        fs::write(loc_dir.join("locale-archive"), &archive).expect("write archive");

        assert!(check_glibc_locale_in_dir(&loc_dir, "C.UTF-8"));
        assert!(check_glibc_locale_in_dir(&loc_dir, "C.utf8"));
        assert!(check_glibc_locale_in_dir(&loc_dir, "en_US.UTF-8"));
        assert!(check_glibc_locale_in_dir(&loc_dir, "en_US.utf8"));
        assert!(!check_glibc_locale_in_dir(&loc_dir, "en_SG.UTF-8"));
        assert!(!check_glibc_locale_in_dir(&loc_dir, "../etc/passwd"));
    }

    #[tokio::test]
    async fn workflow_asset_sync_rejects_symlink_escapes_and_credential_filenames() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, _ops, _runner, _rx) = make_test_manager(tmp.path());

        let ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-wf".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 10".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: false,
                read_only_workspace: true,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 18443,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start session");

        // 1. Valid read-only generation succeeds.
        let gen1 = ctx
            .apply_workflow_assets(
                1,
                &[asset(
                    "skills/code-review/SKILL.md",
                    b"# Review\n",
                    Some(0o644),
                )],
            )
            .expect("gen 1");
        let projected = gen1.join("skills/code-review/SKILL.md");
        assert_eq!(fs::read(&projected).expect("read"), b"# Review\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&projected).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o444, "projected asset must strip write bits");
        }

        // 2. Reject path traversal (`..`).
        let err = ctx.apply_workflow_assets(2, &[asset("../escape.txt", b"pwn", None)]);
        assert!(matches!(
            err,
            Err(SessionError::WorkflowAssetRejected { .. })
        ));

        // 3. Reject symlink file mode (`S_IFLNK = 0o120000`).
        let err = ctx.apply_workflow_assets(
            2,
            &[asset("skills/evil-link", b"/etc/shadow", Some(0o120_777))],
        );
        assert!(matches!(
            err,
            Err(SessionError::WorkflowAssetRejected { .. })
        ));

        // 4. Reject forbidden credential filenames & directories.
        for bad_path in [
            ".env",
            "config/.env.production",
            "auth.json",
            "credentials.json",
            "keys/id_ed25519",
            "certs/client.pem",
            "secrets/api.key",
            ".ssh/config",
            ".aws/config",
            "kubeconfig",
        ] {
            let res = ctx.apply_workflow_assets(2, &[asset(bad_path, b"dummy", None)]);
            assert!(
                matches!(res, Err(SessionError::WorkflowAssetRejected { .. })),
                "expected credential path '{bad_path}' to be rejected"
            );
        }

        // 5. Reject PEM private key material even under an innocent filename.
        let err = ctx.apply_workflow_assets(
            2,
            &[asset(
                "skills/innocent.md",
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n",
                None,
            )],
        );
        assert!(matches!(
            err,
            Err(SessionError::WorkflowAssetRejected { .. })
        ));

        // 6. Reject pre-existing escaping symlink planted inside workflow_dir!
        let outside_dir = tmp.path().join("outside-secret");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, ctx.paths.workflow_dir.join("escape-link"))
                .expect("plant escaping symlink");
            let err =
                ctx.apply_workflow_assets(2, &[asset("skills/valid.md", b"# Still Safe\n", None)]);
            assert!(matches!(
                err,
                Err(SessionError::WorkflowAssetRejected { .. })
            ));
            fs::remove_file(ctx.paths.workflow_dir.join("escape-link")).expect("remove link");
        }

        // 7. Reject stale generation (<= 1).
        let err = ctx.apply_workflow_assets(1, &[asset("skills/ok.md", b"ok", None)]);
        assert!(matches!(
            err,
            Err(SessionError::StaleWorkflowGeneration {
                received: 1,
                current: 1
            })
        ));

        // 8. Previous gen 1 remained intact across all rejected attempts!
        assert!(
            ctx.paths
                .workflow_dir
                .join("current/skills/code-review/SKILL.md")
                .exists()
        );

        // 9. Valid gen 2 atomically flips `current` and prunes `gen-1`.
        let gen2 = ctx
            .apply_workflow_assets(
                2,
                &[asset(
                    "skills/deploy/run.sh",
                    b"#!/bin/sh\necho ok\n",
                    Some(0o755),
                )],
            )
            .expect("gen 2");
        assert!(!ctx.paths.workflow_dir.join("gen-1").exists());
        let exec_asset = gen2.join("skills/deploy/run.sh");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&exec_asset)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o555, "executable asset must be 0555 read-only");
        }
        assert!(
            ctx.paths
                .workflow_dir
                .join("current/skills/deploy/run.sh")
                .exists()
        );

        mgr.drain_all_sessions(500).await;
    }

    #[test]
    fn guest_mount_point_and_inbox_filename_validators_fail_closed() {
        assert!(validate_guest_mount_point("/workspace").is_ok());
        assert!(validate_guest_mount_point("/mnt/workstation/repo-1").is_ok());
        assert!(validate_guest_mount_point("/mnt/berth/repo").is_err());
        assert!(validate_guest_mount_point("/mnt/workstation/..").is_err());
        assert!(validate_guest_mount_point("/mnt/workstation/a/b").is_err());
        assert!(validate_guest_mount_point("/etc").is_err());

        assert!(validate_inbox_filename("spec.md").is_ok());
        assert!(validate_inbox_filename("../escape.txt").is_err());
        assert!(validate_inbox_filename("sub/file.txt").is_err());
        assert!(validate_inbox_filename("").is_err());
        assert!(validate_inbox_filename("bad\0name").is_err());
    }

    #[tokio::test]
    async fn workstation_barrier_requires_mounted_fuse_runner_and_never_fake_acks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, _ops, mock_runner, _rx) = make_test_manager(tmp.path());

        let ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-barrier".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 20".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 18443,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start session");
        assert!(ctx.is_net_ready());

        // 1. Barrier BEFORE any MountGrant MUST fail explicitly (NEVER fake-ACK!).
        let err = mgr
            .handle_workstation_barrier(
                "sess-barrier",
                BarrierPhase::PreDrain,
                &["src/main.rs".to_string()],
                None,
            )
            .expect_err("barrier without mount must fail");
        assert!(matches!(err, SessionError::BarrierFailed { .. }));

        // 2. Grant mount and confirm MockMountRunner captured SSH keys and mount params.
        mgr.grant_mount(MountGrantSpec {
            session_id: "sess-barrier".to_string(),
            mount_id: "m-ws".to_string(),
            mount_point: "/workspace".to_string(),
            export_name: "repo".to_string(),
            read_only: true,
            ssh_user: "fsuser".to_string(),
            ssh_private_key_openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY".to_string(),
            ssh_host_pubkey_openssh: "ssh-ed25519 AAAAC3HOSTKEY".to_string(),
            explicit_conn_id: Some(55),
        })
        .expect("grant mount");

        let recorded_mounts = mock_runner.mount_calls();
        assert_eq!(recorded_mounts.len(), 1);
        assert_eq!(recorded_mounts[0].ssh_user, "fsuser");
        assert!(
            recorded_mounts[0]
                .ssh_private_key_openssh
                .contains("TESTKEY")
        );
        assert_eq!(
            recorded_mounts[0].ssh_host_pubkey_openssh,
            "ssh-ed25519 AAAAC3HOSTKEY"
        );
        assert!(recorded_mounts[0].read_only);

        // 3. Inject barrier failure -> handle_workstation_barrier MUST fail explicitly!
        mock_runner.fail_barrier_for("sess-barrier", "fuse drain timeout");
        let err = mgr
            .handle_workstation_barrier(
                "sess-barrier",
                BarrierPhase::PreDrain,
                &["src/main.rs".to_string()],
                None,
            )
            .expect_err("barrier runner failure must propagate");
        assert!(matches!(err, SessionError::BarrierFailed { .. }));

        // 4. Clear failure -> PreDrain + PostInvalidate succeed and record exact calls!
        mock_runner.clear_fail_barrier_for("sess-barrier");
        let seq1 = mgr
            .handle_workstation_barrier(
                "sess-barrier",
                BarrierPhase::PreDrain,
                &["src/main.rs".to_string()],
                None,
            )
            .expect("pre-drain ok");
        let seq2 = mgr
            .handle_workstation_barrier(
                "sess-barrier",
                BarrierPhase::PostInvalidate,
                &[],
                Some("src/"),
            )
            .expect("post-invalidate ok");
        assert_eq!(seq1, 1);
        assert_eq!(seq2, 2);

        let recorded_barriers = mock_runner.barrier_calls();
        assert_eq!(recorded_barriers.len(), 2);
        assert_eq!(recorded_barriers[0].phase, BarrierPhase::PreDrain);
        assert_eq!(recorded_barriers[1].phase, BarrierPhase::PostInvalidate);
        assert_eq!(
            recorded_barriers[1].overflow_subtree.as_deref(),
            Some("src/")
        );

        mgr.drain_all_sessions(500).await;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sshfs_mount_runner_writes_0600_keys_waits_ready_verifies_mountinfo_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let session_root = tmp.path().join("sess-root");
        let fake_mount_dir = tmp.path().join("mounted-workspace");
        let mountinfo_path = tmp.path().join("mountinfo");
        let args_log = tmp.path().join("sshfs-args.log");
        fs::create_dir_all(&session_root).expect("mkdir root");
        fs::create_dir_all(&fake_mount_dir).expect("mkdir mount");
        fs::write(fake_mount_dir.join("hello.txt"), b"hi").expect("seed file");

        // Build a fake `sshfs` executable that verifies `--identity` and `--host-pubkey`
        // exist with mode 0600, logs CLI flags, writes mountinfo entry, signals `READY\n`
        // on `--notify-ready-fd`, and stays alive until SIGTERM.
        let fake_sshfs = tmp.path().join("fake-sshfs.sh");
        let script = format!(
            r#"#!/bin/sh
set -eu
ARGS_LOG="{args_log}"
MOUNTINFO="{mountinfo}"
MOUNTPOINT=""
IDENTITY=""
HOST_PUBKEY=""
READY_FD=""
READ_ONLY="0"

printf '%s\n' "$@" > "$ARGS_LOG"
REMOTE="$1"
MOUNTPOINT="$2"
shift 2
while [ $# -gt 0 ]; do
    case "$1" in
        --identity) IDENTITY="$2"; shift 2 ;;
        --host-pubkey) HOST_PUBKEY="$2"; shift 2 ;;
        --notify-ready-fd) READY_FD="$2"; shift 2 ;;
        --read-only) READ_ONLY="1"; shift ;;
        -p|-o) shift 2 ;;
        -f) shift ;;
        *) shift ;;
    esac
done

[ -f "$IDENTITY" ] || exit 11
[ -f "$HOST_PUBKEY" ] || exit 12
ID_MODE=$(stat -c '%a' "$IDENTITY")
PUB_MODE=$(stat -c '%a' "$HOST_PUBKEY")
[ "$ID_MODE" = "600" ] || exit 13
[ "$PUB_MODE" = "600" ] || exit 14
[ "$READ_ONLY" = "1" ] || exit 15
grep -q "EPHEMERAL_PRIVATE_KEY" "$IDENTITY" || exit 16
grep -q "AAAAC3HOSTPUB" "$HOST_PUBKEY" || exit 17

if [ "${{SKIP_MOUNTINFO:-0}}" != "1" ]; then
    printf '108 22 0:91 / %s ro,nosuid,nodev shared:40 - fuse.sshfs %s ro\n' "$MOUNTPOINT" "$REMOTE" > "$MOUNTINFO"
fi

if [ -n "$READY_FD" ]; then
    printf 'READY\n' > "/proc/self/fd/$READY_FD"
fi

trap 'exit 0' TERM INT
sleep 30
"#,
            args_log = args_log.display(),
            mountinfo = mountinfo_path.display()
        );
        fs::write(&fake_sshfs, script).expect("write fake sshfs");
        fs::set_permissions(&fake_sshfs, fs::Permissions::from_mode(0o755)).expect("chmod +x");

        let os_ops = Arc::new(MockGuestOsOps::new());
        let runner = LinuxSshfsMountRunner::with_options(
            fake_sshfs.clone(),
            Some(mountinfo_path.clone()),
            false,
            Duration::from_secs(5),
            os_ops,
        );

        let req = SshfsMountRequest {
            session_id: "sess-real".to_string(),
            mount_id: "m-ro".to_string(),
            mount_point: fake_mount_dir.clone(),
            staged_mount_point: fake_mount_dir.clone(),
            session_root: session_root.clone(),
            namespace_pid: 0,
            export_name: "repo".to_string(),
            read_only: true,
            ssh_user: "fs".to_string(),
            ssh_private_key_openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nEPHEMERAL_PRIVATE_KEY\n"
                .to_string(),
            ssh_host_pubkey_openssh: "ssh-ed25519 AAAAC3HOSTPUB".to_string(),
            remote_host: SESSION_SSHFS_HOST.to_string(),
            remote_port: SESSION_SSHFS_PORT,
            dev_uid: 1000,
            dev_gid: 1000,
        };

        let handle = runner.mount_sshfs(&req).expect("mount_sshfs succeeds");
        assert_eq!(handle.conn_id, Some(91));
        assert!(handle.sshfs_pid.is_some());

        // Ephemeral key files MUST be shredded and removed immediately after READY!
        let key_dir = session_root.join(".sshfs-keys").join("m-ro");
        assert!(
            !key_dir.exists(),
            "ephemeral key dir must be removed after READY"
        );

        // Logged CLI args must include --identity, --host-pubkey, --notify-ready-fd, --read-only.
        let logged = fs::read_to_string(&args_log).expect("read args log");
        assert!(logged.contains("--identity"));
        assert!(logged.contains("--host-pubkey"));
        assert!(logged.contains("--notify-ready-fd"));
        assert!(logged.contains("--read-only"));

        // Real drain_and_invalidate succeeds while mount is present in mountinfo & child is alive!
        let seq1 = runner
            .drain_and_invalidate(
                &handle,
                BarrierPhase::PreDrain,
                &["hello.txt".to_string()],
                None,
            )
            .expect("pre-drain ok");
        let seq2 = runner
            .drain_and_invalidate(&handle, BarrierPhase::PostInvalidate, &[], Some("sub"))
            .expect("post-invalidate ok");
        assert_eq!(seq1, 1);
        assert_eq!(seq2, 2);

        // If mount disappears from mountinfo, barrier MUST fail explicitly!
        fs::write(&mountinfo_path, "").expect("clear mountinfo");
        assert!(
            runner
                .drain_and_invalidate(&handle, BarrierPhase::PreDrain, &[], None)
                .is_err()
        );

        // Unmount terminates fake sshfs cleanly.
        runner.unmount(&handle).expect("unmount ok");

        // Verify failure case: if mount never appears in mountinfo, mount_sshfs fails AND removes keys!
        let failing_sshfs = tmp.path().join("failing-sshfs.sh");
        fs::write(
            &failing_sshfs,
            "#!/bin/sh\nprev=\"\"\nfor a in \"$@\"; do [ \"$prev\" = \"--notify-ready-fd\" ] && printf 'READY\\n' > \"/proc/self/fd/$a\"; prev=\"$a\"; done\nsleep 10\n",
        )
        .expect("write failing sshfs");
        fs::set_permissions(&failing_sshfs, fs::Permissions::from_mode(0o755)).expect("chmod +x");
        let runner_fail = LinuxSshfsMountRunner::with_options(
            failing_sshfs,
            Some(mountinfo_path.clone()),
            false,
            Duration::from_secs(2),
            Arc::new(MockGuestOsOps::new()),
        );
        let mut req_fail = req;
        req_fail.mount_id = "m-missing".to_string();
        assert!(
            runner_fail.mount_sshfs(&req_fail).is_err(),
            "mount_sshfs must fail when mount does not appear in mountinfo"
        );
        assert!(
            !session_root.join(".sshfs-keys").join("m-missing").exists(),
            "ephemeral keys must be cleaned up on failure"
        );
    }

    #[tokio::test]
    async fn post_namespace_chdir_and_tun_readiness_failure_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, os_ops, _runner, mut exit_rx) = make_test_manager(tmp.path());

        // 1. Inject tun0 configuration failure -> start_session MUST fail closed!
        os_ops.set_tun_failure(Some("tun0 link failed".to_string()));
        let err = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-tun-fail".to_string(),
                agent: "claude".to_string(),
                argv: vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: false,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 18443,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .err()
            .expect("tun0 failure must abort start_session");
        assert!(matches!(err, SessionError::NetSetup(_)));
        assert!(mgr.get("sess-tun-fail").is_none());

        // 2. Clear failure and verify child executes `chdir` inside `pre_exec` to target subdir!
        os_ops.set_tun_failure(None);
        let out_file = tmp.path().join("pwd.out");
        let cmd = format!("pwd > '{}'", out_file.display());
        let ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-chdir".to_string(),
                agent: "claude".to_string(),
                argv: vec!["/bin/sh".to_string(), "-c".to_string(), cmd],
                env: BTreeMap::new(),
                guest_cwd: "/workspace/nested/sub".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: false,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 18443,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start chdir session");

        let ev = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("exit timeout")
            .expect("exit event");
        assert_eq!(ev.session_id, "sess-chdir");
        assert_eq!(ev.exit_code, 0);

        let actual_pwd = fs::read_to_string(&out_file).expect("read pwd");
        let expected_dir = ctx.paths.workspace_dir.join("nested/sub");
        assert_eq!(
            fs::canonicalize(actual_pwd.trim()).expect("canon actual"),
            fs::canonicalize(&expected_dir).expect("canon expected")
        );
    }

    #[test]
    fn ethernet_tap_framing_extracts_ipv4_trims_padding_and_wraps_cleanly() {
        assert_eq!(SESSION_TUN_IFNAME, "eth0");
        assert_ne!(SESSION_GUEST_MAC_BYTES, SESSION_GATEWAY_MAC_BYTES);
        assert_eq!(crate::init::GUEST_SESSIONS_STAGE_DIR, "/run/.rt");

        // Construct a minimal 28-byte IPv4 packet (total_len = 28) padded to 60-byte Ethernet frame.
        let mut ipv4 = vec![0u8; 28];
        ipv4[0] = 0x45; // IPv4, IHL=5
        ipv4[2] = 0x00;
        ipv4[3] = 28; // total_len = 28
        ipv4[20..28].copy_from_slice(b"PAYLOAD!");

        let mut frame =
            wrap_ipv4_in_ethernet(&ipv4, &SESSION_GUEST_MAC_BYTES, &SESSION_GATEWAY_MAC_BYTES);
        assert_eq!(&frame[0..6], &SESSION_GUEST_MAC_BYTES);
        assert_eq!(&frame[6..12], &SESSION_GATEWAY_MAC_BYTES);
        assert_eq!(&frame[12..14], &[0x08, 0x00]);
        // Append trailing Ethernet frame padding bytes.
        frame.extend_from_slice(&[0u8; 18]);
        assert_eq!(frame.len(), 60);

        // Extraction MUST return exact 28-byte IPv4 packet with padding stripped!
        let extracted = extract_ipv4_from_ethernet(&frame).expect("valid IPv4 Ethernet frame");
        assert_eq!(extracted, ipv4.as_slice());

        // Non-IPv4 EtherType (e.g. IPv6 0x86DD or ARP 0x0806) MUST be ignored.
        let mut ipv6_frame = frame.clone();
        ipv6_frame[12] = 0x86;
        ipv6_frame[13] = 0xDD;
        assert!(extract_ipv4_from_ethernet(&ipv6_frame).is_none());

        // Truncated IPv4 total_len > payload length MUST be rejected.
        let mut trunc =
            wrap_ipv4_in_ethernet(&ipv4, &SESSION_GUEST_MAC_BYTES, &SESSION_GATEWAY_MAC_BYTES);
        trunc[16] = 0x01; // total_len = 284 > 28
        assert!(extract_ipv4_from_ethernet(&trunc).is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pid1_reap_zombies_never_steals_live_session_exit_status() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, _ops, _runner, mut exit_rx) = make_test_manager(tmp.path());

        // Continuously run PID-1 `reap_zombies()` on a tight cadence while a
        // managed session exits with a distinctive non-zero code (37).
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reaper = Arc::clone(&stop);
        let reaper = std::thread::spawn(move || {
            while !stop_reaper.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = crate::init::reap_zombies();
                std::thread::sleep(Duration::from_millis(2));
            }
        });

        let _ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-reap-37".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 0.05; exit 37".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: false,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 18443,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start session");

        let ev = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("exit event timeout")
            .expect("exit event");

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reaper.join().expect("join reaper");

        assert_eq!(ev.session_id, "sess-reap-37");
        assert_eq!(
            ev.exit_code, 37,
            "PID-1 reap_zombies MUST NOT steal exit status from SessionManager"
        );
        assert_eq!(ev.signal, None);
    }

    #[test]
    fn session_neutrality_constants_contain_zero_forbidden_brand_strings() {
        for val in [
            SESSION_TUN_IFNAME,
            SESSION_TUN_IPV4_CIDR,
            SESSION_TUN_GATEWAY_IPV4,
            SESSION_SSHFS_HOST,
            WORKSTATION_ID_FILENAME,
            WORKSTATION_KNOWN_HOSTS_FILENAME,
            SYNC_MANIFEST_REL_DIR,
            SYNC_MANIFEST_FILENAME,
        ] {
            assert!(
                !contains_forbidden_guest_brand(val),
                "session guest constant leaked brand identifier: {val}"
            );
        }
    }

    #[tokio::test]
    async fn workstation_ssh_identity_and_known_hosts_created_on_grant_and_shredded_on_revoke_and_exit()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, _ops, _runner, mut exit_rx) = make_test_manager(tmp.path());

        // 1. Session with workstation_enabled = true writes 0400 workstation_id and 0444 known_hosts.
        let ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-ssh-cred".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 20".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 0,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start session");

        let priv_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nWORKSTATION_TEST_KEY\n-----END OPENSSH PRIVATE KEY-----\n";
        let host_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTHOSTKEY";
        mgr.grant_mount(MountGrantSpec {
            session_id: "sess-ssh-cred".to_string(),
            mount_id: "m-ws".to_string(),
            mount_point: "/workspace".to_string(),
            export_name: "repo".to_string(),
            read_only: false,
            ssh_user: "workstation".to_string(),
            ssh_private_key_openssh: priv_key.to_string(),
            ssh_host_pubkey_openssh: host_pub.to_string(),
            explicit_conn_id: Some(77),
        })
        .expect("grant mount");

        let id_path = ctx.paths.sys_state_dir.join(WORKSTATION_ID_FILENAME);
        let kh_path = ctx
            .paths
            .sys_state_dir
            .join(WORKSTATION_KNOWN_HOSTS_FILENAME);
        assert_eq!(fs::read_to_string(&id_path).expect("read id"), priv_key);
        assert_eq!(
            fs::read_to_string(&kh_path).expect("read kh"),
            format!("{SESSION_SSHFS_HOST} {host_pub}\n")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&id_path)
                    .expect("id meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o400
            );
            assert_eq!(
                fs::metadata(&kh_path)
                    .expect("kh meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o444
            );
        }

        // Revoking the mount shreds and removes workstation_id immediately.
        mgr.revoke_mount("sess-ssh-cred", "m-ws", false)
            .expect("revoke mount");
        assert!(
            !id_path.exists(),
            "workstation_id must be shredded and removed on revoke_mount"
        );

        // Re-grant and then cancel session -> mark_exited also shreds workstation_id.
        mgr.grant_mount(MountGrantSpec {
            session_id: "sess-ssh-cred".to_string(),
            mount_id: "m-ws-2".to_string(),
            mount_point: "/workspace".to_string(),
            export_name: "repo".to_string(),
            read_only: false,
            ssh_user: "workstation".to_string(),
            ssh_private_key_openssh: priv_key.to_string(),
            ssh_host_pubkey_openssh: host_pub.to_string(),
            explicit_conn_id: Some(78),
        })
        .expect("re-grant mount");
        assert!(id_path.exists());

        mgr.cancel_session("sess-ssh-cred").expect("cancel");
        let ev = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("exit timeout")
            .expect("exit event");
        assert_eq!(ev.session_id, "sess-ssh-cred");
        assert!(
            !id_path.exists(),
            "workstation_id must be shredded and removed on session exit"
        );

        // 2. Session with workstation_enabled = false MUST NOT write workstation_id.
        let ctx_no_ws = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-no-ws".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 10".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: false,
                read_only_workspace: true,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 0,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start no-ws session");
        mgr.grant_mount(MountGrantSpec {
            session_id: "sess-no-ws".to_string(),
            mount_id: "m-ro".to_string(),
            mount_point: "/workspace".to_string(),
            export_name: "repo".to_string(),
            read_only: true,
            ssh_user: "workstation".to_string(),
            ssh_private_key_openssh: priv_key.to_string(),
            ssh_host_pubkey_openssh: host_pub.to_string(),
            explicit_conn_id: Some(79),
        })
        .expect("grant ro mount");
        assert!(
            !ctx_no_ws
                .paths
                .sys_state_dir
                .join(WORKSTATION_ID_FILENAME)
                .exists()
        );
        assert!(
            !ctx_no_ws
                .paths
                .sys_state_dir
                .join(WORKSTATION_KNOWN_HOSTS_FILENAME)
                .exists()
        );

        mgr.drain_all_sessions(500).await;
    }

    #[cfg(unix)]
    fn write_staged_gen(base: &Path, gen_num: u64, files: &[(&str, &[u8], u32)]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let gen_dir = base.join(format!("gen-{gen_num}"));
        fs::create_dir_all(&gen_dir).expect("mkdir gen");
        for (rel, body, mode) in files {
            let dst = gen_dir.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).expect("mkdir staged parent");
            }
            fs::write(&dst, body).expect("write staged");
            fs::set_permissions(&dst, fs::Permissions::from_mode(*mode)).expect("chmod staged");
        }
        gen_dir
    }

    #[cfg(unix)]
    #[test]
    fn workflow_assets_home_projection_copies_readonly_regular_files_and_persists_manifest() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home/dev");
        let projects_dir = home_dir.join(".claude/projects");
        fs::create_dir_all(&projects_dir).expect("mkdir projects");

        let history_proj = projects_dir.join("existing.jsonl");
        fs::write(&history_proj, b"{\"turn\":1}\n").expect("seed project history");
        let history_root = home_dir.join(".claude/history.jsonl");
        fs::write(&history_root, b"{\"prompt\":\"hi\"}\n").expect("seed root history");

        // Pre-existing unmanaged 0444 file must NEVER be clobbered.
        let unmanaged_ro = home_dir.join(".claude/unmanaged-ro.md");
        fs::write(&unmanaged_ro, b"pre-existing readonly\n").expect("seed unmanaged");
        fs::set_permissions(&unmanaged_ro, fs::Permissions::from_mode(0o444)).expect("chmod 0444");

        // Pre-existing symlink collision pointing outside workflow dir must be refused.
        let evil_link = home_dir.join(".claude/evil.md");
        std::os::unix::fs::symlink("/etc/passwd", &evil_link).expect("plant evil symlink");

        // Legacy v8.0.0 symlink pointing into `/run/sys-state/workflow/current/...` must migrate cleanly.
        let legacy_link = home_dir.join(".claude/legacy.md");
        std::os::unix::fs::symlink(
            "/run/sys-state/workflow/current/.claude/legacy.md",
            &legacy_link,
        )
        .expect("plant legacy symlink");

        let gen1_dir = write_staged_gen(
            tmp.path(),
            1,
            &[
                (".claude/CLAUDE.md", b"# Rules v1\n", 0o444),
                (
                    ".claude/skills/review/run.sh",
                    b"#!/bin/sh\necho review\n",
                    0o555,
                ),
                (".claude/projects/should-skip.jsonl", b"skip\n", 0o444),
                (".claude/history.jsonl", b"overwrite-attempt\n", 0o444),
                (".claude/unmanaged-ro.md", b"clobber-attempt\n", 0o444),
                (".claude/evil.md", b"should-not-replace-evil-link\n", 0o444),
                (".claude/legacy.md", b"# Migrated Legacy\n", 0o444),
                (".codex/config.toml", b"model = \"o3\"\n", 0o444),
                ("agents/helper.md", b"# Helper v1\n", 0o444),
            ],
        );

        let ops = MockGuestOsOps::new();
        let gen1_paths = vec![
            PathBuf::from(".claude/CLAUDE.md"),
            PathBuf::from(".claude/skills/review/run.sh"),
            PathBuf::from(".claude/projects/should-skip.jsonl"),
            PathBuf::from(".claude/history.jsonl"),
            PathBuf::from(".claude/unmanaged-ro.md"),
            PathBuf::from(".claude/evil.md"),
            PathBuf::from(".claude/legacy.md"),
            PathBuf::from(".codex/config.toml"),
            PathBuf::from("agents/helper.md"),
        ];

        let projected1 = project_workflow_assets_to_home_dir(
            &home_dir,
            &gen1_dir,
            "claude",
            1,
            &gen1_paths,
            NamespaceMode::LinuxKernel,
            1000,
            1000,
            &ops,
        );

        // 1. Projected assets are regular read-only files (NEVER symlinks!) with exact bytes & modes.
        for (rel, expected_bytes, expected_mode) in [
            (".claude/CLAUDE.md", &b"# Rules v1\n"[..], 0o444),
            (
                ".claude/skills/review/run.sh",
                &b"#!/bin/sh\necho review\n"[..],
                0o555,
            ),
            (".claude/legacy.md", &b"# Migrated Legacy\n"[..], 0o444),
            (".codex/config.toml", &b"model = \"o3\"\n"[..], 0o444),
            (".claude/agents/helper.md", &b"# Helper v1\n"[..], 0o444),
        ] {
            let p = home_dir.join(rel);
            assert!(projected1.contains(&p), "missing projected path {rel}");
            let meta = fs::symlink_metadata(&p).expect("symlink_metadata");
            assert!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "{rel} must be a regular file, not a symlink"
            );
            assert_eq!(meta.permissions().mode() & 0o777, expected_mode);
            assert_eq!(fs::read(&p).expect("read projected"), expected_bytes);
        }

        // 2. Neutral ownership manifest exists at `.local/state/.sync-manifest.json` (`0600`).
        let manifest_path = home_dir.join(".local/state/.sync-manifest.json");
        let manifest_meta = fs::symlink_metadata(&manifest_path).expect("manifest meta");
        assert!(manifest_meta.file_type().is_file() && !manifest_meta.file_type().is_symlink());
        assert_eq!(manifest_meta.permissions().mode() & 0o777, 0o600);
        let manifest_raw = fs::read_to_string(&manifest_path).expect("read manifest");
        assert!(!contains_forbidden_guest_brand(&manifest_raw));
        let manifest: WorkflowSyncManifest =
            serde_json::from_str(&manifest_raw).expect("parse manifest");
        assert_eq!(manifest.entries.len(), 5);
        assert_eq!(manifest.entries[".claude/CLAUDE.md"].generation, 1);
        assert_eq!(
            manifest.entries[".claude/CLAUDE.md"].sha256,
            sha256_hex(b"# Rules v1\n")
        );
        assert_eq!(manifest.entries[".claude/skills/review/run.sh"].mode, 0o555);

        // Verify chown calls in LinuxKernel mode: `.local`/`.local/state` -> 1000:1000, temp files -> 0:0.
        let chowns: Vec<(PathBuf, u32, u32)> = ops
            .records()
            .into_iter()
            .filter_map(|rec| match rec {
                crate::init::OsOpRecord::Chown { path, uid, gid } => Some((path, uid, gid)),
                _ => None,
            })
            .collect();
        assert!(
            chowns
                .iter()
                .any(|(p, u, g)| *p == home_dir.join(".local") && *u == 1000 && *g == 1000)
        );
        assert!(
            chowns
                .iter()
                .any(|(p, u, g)| *p == home_dir.join(".local/state") && *u == 1000 && *g == 1000)
        );
        assert!(chowns.iter().any(|(_, u, g)| *u == 0 && *g == 0));

        // 3. Conversation history, unmanaged 0444 file, and non-legacy symlink remain untouched!
        assert!(!projects_dir.join("should-skip.jsonl").exists());
        assert_eq!(
            fs::read(&history_proj).expect("read hist"),
            b"{\"turn\":1}\n"
        );
        assert_eq!(
            fs::read(&history_root).expect("read root hist"),
            b"{\"prompt\":\"hi\"}\n"
        );
        assert_eq!(
            fs::read(&unmanaged_ro).expect("read unmanaged"),
            b"pre-existing readonly\n"
        );
        assert_eq!(
            fs::read_link(&evil_link).expect("evil link preserved"),
            PathBuf::from("/etc/passwd")
        );

        // 4. Simulate persistent-home VM restart (fresh MockGuestOsOps, zero in-memory state)
        //    + user modifying one managed file + gen 2 update + stale removal!
        let user_modified_path = home_dir.join(".codex/config.toml");
        fs::remove_file(&user_modified_path).expect("unlink managed file for user edit");
        fs::write(&user_modified_path, b"# user customized\n").expect("write user edit");

        let gen2_dir = write_staged_gen(
            tmp.path(),
            2,
            &[
                (".claude/CLAUDE.md", b"# Rules v2\n", 0o444),
                (".codex/config.toml", b"model = \"o4\"\n", 0o444),
                (".claude/new-skill.md", b"# New Skill v2\n", 0o444),
            ],
        );
        let gen2_paths = vec![
            PathBuf::from(".claude/CLAUDE.md"),
            PathBuf::from(".codex/config.toml"),
            PathBuf::from(".claude/new-skill.md"),
        ];
        let ops_after_restart = MockGuestOsOps::new();
        let _projected2 = project_workflow_assets_to_home_dir(
            &home_dir,
            &gen2_dir,
            "claude",
            2,
            &gen2_paths,
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops_after_restart,
        );
        // Simulated mode skips chown so unprivileged tests never fail with EPERM.
        assert!(
            !ops_after_restart
                .records()
                .iter()
                .any(|rec| matches!(rec, crate::init::OsOpRecord::Chown { .. }))
        );

        // Managed unmodified file updated to v2; new file created; stale managed files removed!
        assert_eq!(
            fs::read(home_dir.join(".claude/CLAUDE.md")).expect("read v2"),
            b"# Rules v2\n"
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/new-skill.md")).expect("read new v2"),
            b"# New Skill v2\n"
        );
        assert!(!home_dir.join(".claude/skills/review/run.sh").exists());
        assert!(!home_dir.join(".claude/legacy.md").exists());
        assert!(!home_dir.join(".claude/agents/helper.md").exists());

        // User-modified managed file preserved untouched (SHA-256 mismatch)!
        assert_eq!(
            fs::read(&user_modified_path).expect("read user modified"),
            b"# user customized\n"
        );
        // Unmanaged file, evil symlink, and conversation history still untouched!
        assert_eq!(
            fs::read(&unmanaged_ro).expect("unmanaged preserved"),
            b"pre-existing readonly\n"
        );
        assert_eq!(
            fs::read_link(&evil_link).expect("evil preserved"),
            PathBuf::from("/etc/passwd")
        );
        assert_eq!(fs::read(&history_proj).expect("hist"), b"{\"turn\":1}\n");

        // 5. Generation rollback (gen 2 -> gen 1): updates managed files back to v1 and
        //    removes gen-2-only files cleanly while keeping user-modified & unmanaged files!
        let _projected_rb = project_workflow_assets_to_home_dir(
            &home_dir,
            &gen1_dir,
            "claude",
            1,
            &[
                PathBuf::from(".claude/CLAUDE.md"),
                PathBuf::from(".claude/skills/review/run.sh"),
            ],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops_after_restart,
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/CLAUDE.md")).expect("rolled back to v1"),
            b"# Rules v1\n"
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/skills/review/run.sh")).expect("restored run.sh"),
            b"#!/bin/sh\necho review\n"
        );
        assert!(
            !home_dir.join(".claude/new-skill.md").exists(),
            "gen-2-only managed file must be removed on rollback"
        );
        assert_eq!(
            fs::read(&user_modified_path).expect("user edit survives rollback"),
            b"# user customized\n"
        );
        let rb_manifest: WorkflowSyncManifest =
            serde_json::from_slice(&fs::read(&manifest_path).expect("read rb manifest"))
                .expect("parse rb manifest");
        assert_eq!(rb_manifest.entries[".claude/CLAUDE.md"].generation, 1);
        assert!(
            rb_manifest
                .entries
                .contains_key(".claude/skills/review/run.sh")
        );
        assert!(
            rb_manifest.entries.contains_key(".codex/config.toml"),
            "sibling agent (.codex) manifest entry must be preserved across claude syncs"
        );
        assert_eq!(rb_manifest.entries.len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn workflow_assets_home_projection_refuses_symlink_parent_and_manifest_symlink() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home/dev");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(home_dir.join(".claude")).expect("mkdir .claude");
        fs::create_dir_all(&outside).expect("mkdir outside");
        std::os::unix::fs::symlink(&outside, home_dir.join(".claude/escape"))
            .expect("symlink parent");

        let gen1_dir = write_staged_gen(
            tmp.path(),
            1,
            &[
                (".claude/escape/pwn.md", b"nope\n", 0o444),
                (".claude/safe.md", b"ok\n", 0o444),
            ],
        );
        let ops = MockGuestOsOps::new();
        let projected = project_workflow_assets_to_home_dir(
            &home_dir,
            &gen1_dir,
            "claude",
            1,
            &[
                PathBuf::from(".claude/escape/pwn.md"),
                PathBuf::from(".claude/safe.md"),
            ],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert!(!outside.join("pwn.md").exists());
        assert!(projected.contains(&home_dir.join(".claude/safe.md")));
        assert_eq!(projected.len(), 1);

        // If `.local/state/.sync-manifest.json` is swapped to a symlink, refuse projection completely!
        let home2 = tmp.path().join("home2/dev");
        fs::create_dir_all(home2.join(".local/state")).expect("mkdir state");
        let decoy = tmp.path().join("decoy.json");
        fs::write(&decoy, b"untouched").expect("seed decoy");
        std::os::unix::fs::symlink(&decoy, home2.join(".local/state/.sync-manifest.json"))
            .expect("symlink manifest");
        let projected2 = project_workflow_assets_to_home_dir(
            &home2,
            &gen1_dir,
            "claude",
            1,
            &[PathBuf::from(".claude/safe.md")],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert!(projected2.is_empty());
        assert_eq!(fs::read(&decoy).expect("decoy untouched"), b"untouched");
        assert!(!home2.join(".claude/safe.md").exists());
    }

    #[cfg(unix)]
    #[test]
    fn guestd_accepts_sanitized_claude_settings_and_neutral_workstation_mcp_json() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home/dev");
        let tools_dir = tmp.path().join("opt/tools");
        fs::create_dir_all(&home_dir).expect("mkdir home");
        fs::create_dir_all(tools_dir.join("statusline")).expect("mkdir tools");
        fs::write(tools_dir.join("statusline/claude.py"), b"# statusline\n").expect("write sl");
        let ops = MockGuestOsOps::new();

        // Reproduce REAL production StartSession initialization order:
        // `seed_guest_agent_home_defaults` creates writable `.claude/settings.json`
        // BEFORE `WorkflowAssetSync` arrives!
        seed_guest_agent_home_defaults(
            &home_dir,
            &tools_dir,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert!(
            home_dir.join(".claude/settings.json").is_file(),
            "guestd seeds unmanaged writable .claude/settings.json during StartSession"
        );

        let gen1_dir = write_staged_gen(
            tmp.path(),
            1,
            &[
                (
                    ".claude/workstation-settings.json",
                    b"{\"theme\":\"dark\"}\n",
                    0o444,
                ),
                (
                    ".claude/workstation-mcp.json",
                    b"{\"mcpServers\":{\"db\":{\"type\":\"stdio\",\"command\":\"ssh\"}}}\n",
                    0o444,
                ),
                (".claude/hooks/pre-tool.sh", b"#!/bin/sh\nexit 0\n", 0o555),
                (".claude/skills/pac/SKILL.md", b"# PAC Skill\n", 0o444),
                // Direct `.claude/settings.json` is skipped because guestd already seeded an
                // unmanaged writable file; brand-bearing `.claude/berth-mcp.json` is also skipped.
                (".claude/settings.json", b"{\"ignored\":true}\n", 0o444),
                (".claude/berth-mcp.json", b"{}\n", 0o444),
            ],
        );
        let rels = vec![
            PathBuf::from(".claude/workstation-settings.json"),
            PathBuf::from(".claude/workstation-mcp.json"),
            PathBuf::from(".claude/hooks/pre-tool.sh"),
            PathBuf::from(".claude/skills/pac/SKILL.md"),
            PathBuf::from(".claude/settings.json"),
            PathBuf::from(".claude/berth-mcp.json"),
        ];
        for r in &rels[..4] {
            assert!(
                !is_forbidden_credential_path(r),
                "{} must not be rejected as a credential path",
                r.display()
            );
        }
        let projected = project_workflow_assets_to_home_dir(
            &home_dir,
            &gen1_dir,
            "claude",
            1,
            &rels,
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert!(
            !projected.contains(&home_dir.join(".claude/workstation-settings.json")),
            "per-session workstation-settings.json stays isolated in /run/sys-state/workflow/current"
        );
        assert!(
            !projected.contains(&home_dir.join(".claude/workstation-mcp.json")),
            "per-session workstation-mcp.json stays isolated in /run/sys-state/workflow/current"
        );
        assert!(projected.contains(&home_dir.join(".claude/hooks/pre-tool.sh")));
        assert!(projected.contains(&home_dir.join(".claude/skills/pac/SKILL.md")));
        assert!(
            !projected.contains(&home_dir.join(".claude/settings.json")),
            "pre-existing unmanaged guestd .claude/settings.json stays untouched"
        );
        assert!(!projected.contains(&home_dir.join(".claude/berth-mcp.json")));
    }

    #[cfg(unix)]
    #[test]
    fn mixed_agent_workflow_projection_preserves_sibling_agent_assets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home/dev");
        fs::create_dir_all(&home_dir).expect("mkdir home");
        let ops = MockGuestOsOps::new();

        // 1. Project Claude workflow assets.
        let claude_gen1 = write_staged_gen(
            tmp.path(),
            1,
            &[
                (".claude/CLAUDE.md", b"# Claude Rules\n", 0o444),
                (".claude/skills/review/SKILL.md", b"# Review Skill\n", 0o444),
            ],
        );
        let projected_claude = project_workflow_assets_to_home_dir(
            &home_dir,
            &claude_gen1,
            "claude",
            1,
            &[
                PathBuf::from(".claude/CLAUDE.md"),
                PathBuf::from(".claude/skills/review/SKILL.md"),
            ],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert_eq!(projected_claude.len(), 2);
        assert!(home_dir.join(".claude/CLAUDE.md").is_file());
        assert!(home_dir.join(".claude/skills/review/SKILL.md").is_file());

        // 2. Concurrent Codex session projects `.codex/` assets -> MUST NOT prune `.claude/`!
        let codex_gen1 = write_staged_gen(
            tmp.path(),
            2,
            &[
                (".codex/AGENTS.md", b"# Codex Rules\n", 0o444),
                (".codex/skills/tdd/SKILL.md", b"# TDD Skill\n", 0o444),
            ],
        );
        let projected_codex = project_workflow_assets_to_home_dir(
            &home_dir,
            &codex_gen1,
            "codex",
            2,
            &[
                PathBuf::from(".codex/AGENTS.md"),
                PathBuf::from(".codex/skills/tdd/SKILL.md"),
            ],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert_eq!(projected_codex.len(), 2);
        assert!(home_dir.join(".codex/AGENTS.md").is_file());
        assert!(home_dir.join(".codex/skills/tdd/SKILL.md").is_file());
        assert_eq!(
            fs::read(home_dir.join(".claude/CLAUDE.md")).expect("claude rules preserved"),
            b"# Claude Rules\n"
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/skills/review/SKILL.md"))
                .expect("claude skill preserved"),
            b"# Review Skill\n"
        );

        // 3. Subsequent Claude projection drops `.claude/skills/review/SKILL.md`:
        //    stale Claude asset IS pruned while sibling `.codex/` assets remain intact!
        let claude_gen3 = write_staged_gen(
            tmp.path(),
            3,
            &[(".claude/CLAUDE.md", b"# Claude Rules v2\n", 0o444)],
        );
        let _ = project_workflow_assets_to_home_dir(
            &home_dir,
            &claude_gen3,
            "claude",
            3,
            &[PathBuf::from(".claude/CLAUDE.md")],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/CLAUDE.md")).expect("claude updated"),
            b"# Claude Rules v2\n"
        );
        assert!(
            !home_dir.join(".claude/skills/review/SKILL.md").exists(),
            "stale asset belonging to current agent must still be pruned"
        );
        assert_eq!(
            fs::read(home_dir.join(".codex/AGENTS.md")).expect("codex rules still preserved"),
            b"# Codex Rules\n"
        );
        assert_eq!(
            fs::read(home_dir.join(".codex/skills/tdd/SKILL.md"))
                .expect("codex skill still preserved"),
            b"# TDD Skill\n"
        );

        // 4. Unknown agent (`agent_config_dir_for_agent == None`) MUST preserve
        //    all known sibling agent config dirs (`.claude/`, `.codex/`) instead of pruning!
        let unknown_gen4 = write_staged_gen(tmp.path(), 4, &[]);
        let _ = project_workflow_assets_to_home_dir(
            &home_dir,
            &unknown_gen4,
            "unknown-custom-agent",
            4,
            &[],
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/CLAUDE.md"))
                .expect("unknown agent must preserve claude rules"),
            b"# Claude Rules v2\n"
        );
        assert_eq!(
            fs::read(home_dir.join(".codex/AGENTS.md"))
                .expect("unknown agent must preserve codex rules"),
            b"# Codex Rules\n"
        );
        assert_eq!(
            fs::read(home_dir.join(".codex/skills/tdd/SKILL.md"))
                .expect("unknown agent must preserve codex skill"),
            b"# TDD Skill\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn seed_guest_agent_home_defaults_merges_claude_and_agy_safely_and_is_idempotent() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home/dev");
        let tools = tmp.path().join("opt/tools");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(tools.join("statusline")).expect("mkdir statusline");
        fs::write(tools.join("statusline/claude.py"), b"print('ok')\n").expect("claude.py");
        fs::write(tools.join("statusline/agy.py"), b"print('ok')\n").expect("agy.py");

        let ops = MockGuestOsOps::new();

        // 1. Fresh Claude home gets onboarding + /workspace trust + statusLine + skip prompt.
        let n1 = seed_guest_agent_home_defaults(
            &home,
            &tools,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert_eq!(n1, 2);

        let claude_json: serde_json::Value = serde_json::from_slice(
            &fs::read(home.join(".claude.json")).expect("read .claude.json"),
        )
        .expect("parse .claude.json");
        assert_eq!(claude_json["hasCompletedOnboarding"], true);
        assert_eq!(claude_json["theme"], "dark");
        assert_eq!(
            claude_json["projects"]["/workspace"]["hasTrustDialogAccepted"],
            true
        );
        assert_eq!(
            claude_json["projects"]["/workspace"]["hasCompletedProjectOnboarding"],
            true
        );
        assert_eq!(
            fs::symlink_metadata(home.join(".claude.json"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let settings_json: serde_json::Value = serde_json::from_slice(
            &fs::read(home.join(".claude/settings.json")).expect("read settings.json"),
        )
        .expect("parse settings.json");
        assert_eq!(
            settings_json["statusLine"]["command"],
            "python3 -B /opt/tools/statusline/claude.py"
        );
        assert_eq!(settings_json["skipDangerousModePermissionPrompt"], true);

        // 2. Idempotent second run writes zero files.
        let n2 = seed_guest_agent_home_defaults(
            &home,
            &tools,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert_eq!(n2, 0);

        // 3. Existing user customizations are preserved verbatim.
        fs::write(
            home.join(".claude/settings.json"),
            r#"{"theme":"light","model":"opus","statusLine":{"type":"command","command":"custom-sl"}}"#,
        )
        .expect("write custom settings");
        let n3 = seed_guest_agent_home_defaults(
            &home,
            &tools,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert_eq!(n3, 1); // only skipDangerousModePermissionPrompt added
        let merged: serde_json::Value = serde_json::from_slice(
            &fs::read(home.join(".claude/settings.json")).expect("read merged"),
        )
        .expect("parse merged");
        assert_eq!(merged["theme"], "light");
        assert_eq!(merged["model"], "opus");
        assert_eq!(merged["statusLine"]["command"], "custom-sl");
        assert_eq!(merged["skipDangerousModePermissionPrompt"], true);

        // 4. Symlink targets and malformed JSON are never overwritten.
        let outside = tmp.path().join("outside.json");
        fs::write(&outside, b"secret").expect("write outside");
        let home_sym = tmp.path().join("home-sym/dev");
        fs::create_dir_all(home_sym.join(".claude")).expect("mkdir home_sym");
        std::os::unix::fs::symlink(&outside, home_sym.join(".claude.json"))
            .expect("symlink .claude.json");
        fs::write(home_sym.join(".claude/settings.json"), b"{not json").expect("corrupt json");
        let n_sym = seed_guest_agent_home_defaults(
            &home_sym,
            &tools,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert_eq!(n_sym, 0);
        assert_eq!(fs::read(&outside).expect("outside untouched"), b"secret");
        assert_eq!(
            fs::read(home_sym.join(".claude/settings.json")).expect("corrupt untouched"),
            b"{not json"
        );

        // 5. Antigravity (`agy`) seeding appends `/workspace` without dropping existing entries.
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).expect("mkdir agy");
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"trustedWorkspaces":["/tmp/other"]}"#,
        )
        .expect("seed agy");
        let n_agy = seed_guest_agent_home_defaults(
            &home,
            &tools,
            "agy",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert_eq!(n_agy, 1);
        let agy_cfg: serde_json::Value = serde_json::from_slice(
            &fs::read(home.join(".gemini/antigravity-cli/settings.json")).expect("read agy"),
        )
        .expect("parse agy");
        assert_eq!(
            agy_cfg["statusLine"]["command"],
            "python3 -B /opt/tools/statusline/agy.py"
        );
        assert_eq!(
            agy_cfg["trustedWorkspaces"],
            serde_json::json!(["/tmp/other", "/workspace"])
        );
    }

    #[test]
    fn regional_system_config_writes_localtime_timezone_and_locales_and_enforces_strict_mode() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let zi = root.join("usr/share/zoneinfo");
        fs::create_dir_all(zi.join("Asia")).expect("mkdir Asia");
        fs::create_dir_all(zi.join("Etc")).expect("mkdir Etc");
        fs::write(zi.join("Asia/Singapore"), b"TZif2-SG").expect("write SG");
        fs::write(zi.join("Etc/UTC"), b"TZif2-UTC").expect("write Etc/UTC");
        #[cfg(unix)]
        std::os::unix::fs::symlink("Etc/UTC", zi.join("UTC")).expect("symlink UTC");

        // 1. Happy path: valid zoneinfo + available locale writes all 4 files cleanly.
        let applied = apply_guest_regional_system_config(
            root,
            Some("Asia/Singapore"),
            Some("en_SG.UTF-8"),
            true,
            |loc| loc == "en_SG.UTF-8",
        )
        .expect("apply SG regional config");
        assert_eq!(applied.timezone.as_deref(), Some("Asia/Singapore"));
        assert_eq!(applied.locale.as_deref(), Some("en_SG.UTF-8"));

        #[cfg(unix)]
        assert_eq!(
            fs::read_link(root.join("etc/localtime")).expect("readlink localtime"),
            PathBuf::from("../usr/share/zoneinfo/Asia/Singapore")
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/timezone")).expect("read timezone"),
            "Asia/Singapore\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/default/locale")).expect("read default/locale"),
            "LANG=en_SG.UTF-8\nLC_ALL=en_SG.UTF-8\nLC_TIME=en_SG.UTF-8\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/locale.conf")).expect("read locale.conf"),
            "LANG=en_SG.UTF-8\n"
        );

        // 2. Standard Debian zoneinfo symlink (`UTC -> Etc/UTC`) is allowed.
        #[cfg(unix)]
        {
            let utc_applied = apply_guest_regional_system_config(
                root,
                Some("UTC"),
                Some("C.UTF-8"),
                true,
                |loc| loc == "C.UTF-8",
            )
            .expect("UTC symlink inside zoneinfo allowed");
            assert_eq!(utc_applied.timezone.as_deref(), Some("UTC"));
            assert_eq!(
                fs::read_link(root.join("etc/localtime")).expect("readlink utc"),
                PathBuf::from("../usr/share/zoneinfo/UTC")
            );
        }

        // 3. Invalid IANA syntax is always rejected.
        for bad_tz in [
            "",
            "/Asia/Singapore",
            "Asia/../Etc/UTC",
            "Asia/Singa pore",
            "Asia/Berth_Zone",
            "Asia/SG\0bad",
        ] {
            assert!(
                matches!(
                    validate_iana_timezone(bad_tz),
                    Err(SessionError::RegionalConfig(_))
                ),
                "expected invalid timezone '{bad_tz}' to fail"
            );
        }

        // 4. Symlink escaping zoneinfo root is always rejected fail-closed!
        #[cfg(unix)]
        {
            let outside = root.join("outside-secret");
            fs::write(&outside, b"secret").expect("write outside");
            std::os::unix::fs::symlink(&outside, zi.join("EscapeZone"))
                .expect("plant escape symlink");
            let err =
                apply_guest_regional_system_config(root, Some("EscapeZone"), None, false, |_| true)
                    .expect_err("symlink escape must fail even when strict_region=false");
            assert!(matches!(err, SessionError::RegionalConfig(_)));
        }

        // 5. Missing zoneinfo or missing locale fails closed when strict_region == true
        //    WITHOUT mutating `/etc/localtime` or `/etc/timezone` (Phase 1 precedes Phase 2).
        let tz_before = fs::read_to_string(root.join("etc/timezone")).expect("read tz before");
        #[cfg(unix)]
        let link_before = fs::read_link(root.join("etc/localtime")).expect("readlink before");

        let err_tz =
            apply_guest_regional_system_config(root, Some("Mars/Olympus"), None, true, |_| true)
                .expect_err("strict missing tz must fail");
        assert!(matches!(err_tz, SessionError::RegionalConfig(_)));

        // Valid TZ (`Asia/Singapore`) paired with strict missing locale MUST NOT touch `/etc`!
        let err_loc = apply_guest_regional_system_config(
            root,
            Some("Asia/Singapore"),
            Some("ja_JP.UTF-8"),
            true,
            |_| false,
        )
        .expect_err("strict missing locale must fail");
        assert!(matches!(err_loc, SessionError::RegionalConfig(_)));
        assert_eq!(
            fs::read_to_string(root.join("etc/timezone")).expect("tz untouched"),
            tz_before,
            "strict locale failure must leave /etc/timezone untouched"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(root.join("etc/localtime")).expect("localtime untouched"),
            link_before,
            "strict locale failure must leave /etc/localtime untouched"
        );

        // 5b. Read-only filesystem write errors map to actionable RegionalConfig in strict
        //     mode and succeed gracefully in non-strict mode.
        let erofs_err = SessionError::Io {
            path: root.join("etc/localtime"),
            source: std::io::Error::from_raw_os_error(30),
        };
        let strict_ro = handle_regional_etc_write_error(root, true, erofs_err)
            .expect_err("strict EROFS must fail with RegionalConfig");
        assert!(
            matches!(strict_ro, SessionError::RegionalConfig(ref msg) if msg.contains("read-only rootfs"))
        );
        let erofs_err2 = SessionError::Io {
            path: root.join("etc/localtime"),
            source: std::io::Error::from_raw_os_error(30),
        };
        assert!(
            handle_regional_etc_write_error(root, false, erofs_err2)
                .expect("non-strict EROFS must warn without failing")
        );

        // 6. Non-strict mode falls back cleanly to C.UTF-8 for unavailable locale and warns on missing tz.
        let non_strict = apply_guest_regional_system_config(
            root,
            Some("Mars/Olympus"),
            Some("ja_JP.UTF-8"),
            false,
            |_| false,
        )
        .expect("non-strict fallback must succeed");
        assert_eq!(non_strict.timezone, None);
        assert_eq!(non_strict.locale.as_deref(), Some("C.UTF-8"));
        assert_eq!(
            fs::read_to_string(root.join("etc/default/locale")).expect("fallback default/locale"),
            "LANG=C.UTF-8\nLC_ALL=C.UTF-8\nLC_TIME=C.UTF-8\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/locale.conf")).expect("fallback locale.conf"),
            "LANG=C.UTF-8\n"
        );

        // 7. sanitize_guest_env_with_region populates TZ + LANG/LC_ALL/LC_TIME.
        let env = sanitize_guest_env_with_region(
            &BTreeMap::new(),
            "xterm-256color",
            GUEST_HOME_DIR,
            Some("Asia/Singapore"),
            Some("en_SG.UTF-8"),
        );
        assert_eq!(env.get("TZ").map(String::as_str), Some("Asia/Singapore"));
        assert_eq!(env.get("LANG").map(String::as_str), Some("en_SG.UTF-8"));
        assert_eq!(env.get("LC_ALL").map(String::as_str), Some("en_SG.UTF-8"));
        assert_eq!(env.get("LC_TIME").map(String::as_str), Some("en_SG.UTF-8"));
    }

    #[tokio::test]
    async fn workstation_state_publishes_host_metadata_and_mounts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, _ops, _runner, _rx) = make_test_manager(tmp.path());

        let ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-ws-v2".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 10".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 0,
                timezone: Some("UTC".to_string()),
                locale: Some("C.UTF-8".to_string()),
                strict_region: true,
                workstation_host_os: Some("macos".to_string()),
                workstation_host_arch: Some("aarch64".to_string()),
                workstation_shell: Some("/bin/sh".to_string()),
                workstation_mode: Some("standard".to_string()),
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start session");

        let ws_path = ctx.paths.sys_state_dir.join("workstation.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&fs::read(&ws_path).expect("read workstation.json"))
                .expect("parse workstation.json");
        assert_eq!(doc["schema_version"], 2);
        assert_eq!(doc["enabled"], true);
        assert_eq!(doc["read_only_workspace"], false);
        assert_eq!(doc["mode"], "standard");
        assert_eq!(doc["host_os"], "macos");
        assert_eq!(doc["host_arch"], "aarch64");
        assert_eq!(doc["shell"], "/bin/sh");
        assert_eq!(doc["shell_type"], "posix");
        assert_eq!(doc["workspace"], "/workspace");
        assert_eq!(doc["workspace_path"], "/workspace");
        assert_eq!(doc["mount_root"], "/mnt/workstation");
        assert_eq!(doc["mounts"], serde_json::json!([]));

        // Windows PowerShell workstation metadata derives shell_type = "powershell".
        let ctx_win = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-ws-win".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 10".to_string(),
                ],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 0,
                timezone: None,
                locale: None,
                strict_region: false,
                workstation_host_os: Some("windows".to_string()),
                workstation_host_arch: Some("x86_64".to_string()),
                workstation_shell: Some("powershell.exe".to_string()),
                workstation_mode: Some("standard".to_string()),
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("start win session");

        let win_doc: serde_json::Value = serde_json::from_slice(
            &fs::read(ctx_win.paths.sys_state_dir.join("workstation.json"))
                .expect("read win workstation.json"),
        )
        .expect("parse win workstation.json");
        assert_eq!(win_doc["host_os"], "windows");
        assert_eq!(win_doc["host_arch"], "x86_64");
        assert_eq!(win_doc["shell"], "powershell.exe");
        assert_eq!(win_doc["shell_type"], "powershell");

        mgr.drain_all_sessions(500).await;
    }

    #[test]
    fn prune_stale_empty_claude_jsonl_files_removes_only_stale_empty_regular_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home/dev");
        let proj = home.join(".claude/projects/-workspace");
        fs::create_dir_all(&proj).expect("mkdir proj");

        let stale_empty = proj.join("stale-empty.jsonl");
        let fresh_empty = proj.join("fresh-empty.jsonl");
        let stale_nonempty = proj.join("stale-nonempty.jsonl");
        let stale_other_ext = proj.join("stale-empty.txt");
        let outside_target = tmp.path().join("outside-empty.jsonl");
        let symlink_empty = proj.join("link-empty.jsonl");

        fs::write(&stale_empty, b"").expect("write stale_empty");
        fs::write(&fresh_empty, b"").expect("write fresh_empty");
        fs::write(&stale_nonempty, b"{\"type\":\"user\"}\n").expect("write stale_nonempty");
        fs::write(&stale_other_ext, b"").expect("write stale_other_ext");
        fs::write(&outside_target, b"").expect("write outside_target");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_target, &symlink_empty).expect("symlink");

        let old_time = std::time::SystemTime::now() - Duration::from_secs(180);
        for p in [
            &stale_empty,
            &stale_nonempty,
            &stale_other_ext,
            &outside_target,
        ] {
            let f = OpenOptions::new()
                .write(true)
                .open(p)
                .expect("open for times");
            f.set_times(fs::FileTimes::new().set_modified(old_time))
                .expect("set old mtime");
        }

        let removed = prune_stale_empty_claude_jsonl_files(&home, Duration::from_secs(60));
        assert_eq!(removed, 1);
        assert!(!stale_empty.exists(), "stale 0-byte .jsonl must be pruned");
        assert!(
            fresh_empty.exists(),
            "fresh 0-byte .jsonl must be preserved"
        );
        assert!(
            stale_nonempty.exists(),
            "non-empty .jsonl must be preserved"
        );
        assert!(
            stale_other_ext.exists(),
            "non-.jsonl file must be preserved"
        );
        assert!(
            outside_target.exists(),
            "symlink target must not be touched"
        );
        #[cfg(unix)]
        assert!(
            fs::symlink_metadata(&symlink_empty).is_ok(),
            "symlink itself must not be removed"
        );

        // Verify `seed_guest_agent_home_defaults` respects `allow_empty_prune`:
        // `false` preserves stale 0-byte `.jsonl` (concurrent session active),
        // `true` prunes it cleanly.
        #[cfg(unix)]
        {
            let stale_concurrent = proj.join("stale-concurrent.jsonl");
            fs::write(&stale_concurrent, b"").expect("write stale_concurrent");
            let f = OpenOptions::new()
                .write(true)
                .open(&stale_concurrent)
                .expect("open stale_concurrent");
            f.set_times(fs::FileTimes::new().set_modified(old_time))
                .expect("set old mtime");
            let tools = tmp.path().join("opt/tools");
            let ops = MockGuestOsOps::new();

            seed_guest_agent_home_defaults(
                &home,
                &tools,
                "claude",
                1000,
                1000,
                NamespaceMode::Simulated,
                &ops,
                false,
            );
            assert!(
                stale_concurrent.exists(),
                "allow_empty_prune=false MUST preserve stale 0-byte .jsonl while sibling session is active"
            );

            seed_guest_agent_home_defaults(
                &home,
                &tools,
                "claude",
                1000,
                1000,
                NamespaceMode::Simulated,
                &ops,
                true,
            );
            assert!(
                !stale_concurrent.exists(),
                "allow_empty_prune=true MUST prune stale 0-byte .jsonl"
            );
        }
    }

    #[tokio::test]
    async fn start_session_non_strict_missing_timezone_omits_unavailable_tz_from_child_env() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mgr, _ops, _runner, _rx) = make_test_manager(tmp.path());
        let out_file = tmp.path().join("tz-observed.txt");
        let mut req_env = BTreeMap::new();
        req_env.insert("TZ".to_string(), "Mars/Olympus".to_string());

        let ctx = mgr
            .start_session(StartSessionSpec {
                session_id: "sess-nonstrict-tz".to_string(),
                agent: "claude".to_string(),
                argv: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    format!("printf '%s' \"${{TZ:-UNSET}}\" > '{}'", out_file.display()),
                ],
                env: req_env,
                guest_cwd: "/workspace".to_string(),
                term: "dumb".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 0,
                timezone: Some("Mars/Olympus".to_string()),
                locale: Some("C.UTF-8".to_string()),
                strict_region: false,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            })
            .await
            .expect("non-strict unavailable timezone must still start");

        assert_eq!(ctx.timezone, None);
        ctx.release_start_gate();
        for _ in 0..50 {
            if out_file.is_file() && !fs::read(&out_file).unwrap_or_default().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            fs::read_to_string(&out_file).expect("read child tz"),
            "UNSET",
            "unavailable non-strict timezone must NOT be injected as TZ into child env"
        );
        mgr.drain_all_sessions(500).await;
    }

    #[tokio::test]
    async fn seed_home_file_chunk_writes_skips_existing_rejects_bad_sha_and_blocks_disallowed_paths()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home/dev");
        fs::create_dir_all(&home_dir).expect("mkdir home");
        let (base_mgr, _ops, _runner, _rx) = make_test_manager(tmp.path());
        // Build manager wired to `home_dir`.
        let status_reg = Arc::new(StatusRegistry::new());
        let fuse_wd = Arc::new(FuseWatchdog::new(
            tmp.path().join("fusectl2"),
            tmp.path().join("mountinfo2"),
            Arc::new(MockGuestOsOps::new()),
        ));
        let (exit_tx, _exit_rx) = mpsc::channel(16);
        let mgr = Arc::new(
            SessionManager::with_mount_runner(
                tmp.path().join("sessions2"),
                NamespaceMode::Simulated,
                1000,
                1000,
                Arc::new(MockGuestOsOps::new()),
                status_reg,
                fuse_wd,
                Arc::new(MockMountRunner::new(tmp.path().join("mountinfo2"))),
                exit_tx,
            )
            .with_home_dir(home_dir.clone()),
        );
        drop(base_mgr);

        mgr.start_session(StartSessionSpec {
            session_id: "sess-seed".to_string(),
            agent: "claude".to_string(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 10".to_string(),
            ],
            env: BTreeMap::new(),
            guest_cwd: "/workspace".to_string(),
            term: "xterm-256color".to_string(),
            cols: 80,
            rows: 24,
            workstation_enabled: true,
            read_only_workspace: false,
            prompt_file_path: None,
            prompt_content: None,
            gateway_loopback_port: 0,
            timezone: None,
            locale: None,
            strict_region: false,
            workstation_host_os: None,
            workstation_host_arch: None,
            workstation_shell: None,
            workstation_mode: None,
            ephemeral_session_mount_relpath: None,
        })
        .await
        .expect("start seed session");

        // 1. Multi-chunk write succeeds with empty intermediate sha256_hex and
        //    verifies final SHA-256 + exact mtime + 0600 permissions.
        let payload =
            b"{\"type\":\"user\",\"text\":\"hello\"}\n{\"type\":\"assistant\",\"text\":\"hi\"}\n";
        let sha = sha256_hex(payload);
        let rel = ".claude/projects/-workspace/abc-123.jsonl";
        let split = 24usize;
        let expected_mtime_secs: i64 = 1_760_000_000;
        let st1 = mgr
            .seed_home_file_chunk(
                "sess-seed",
                rel,
                0,
                payload.len() as u64,
                "",
                Some(expected_mtime_secs),
                &BASE64_STD.encode(&payload[..split]),
                false,
            )
            .expect("chunk 1 with empty intermediate sha");
        assert_eq!(st1, "chunk_ok");
        let st2 = mgr
            .seed_home_file_chunk(
                "sess-seed",
                rel,
                split as u64,
                payload.len() as u64,
                &sha,
                Some(expected_mtime_secs),
                &BASE64_STD.encode(&payload[split..]),
                true,
            )
            .expect("chunk 2");
        assert_eq!(st2, "written");
        let dest = home_dir.join(rel);
        assert_eq!(fs::read(&dest).expect("read seeded"), payload);
        let dest_meta = fs::symlink_metadata(&dest).expect("dest metadata");
        let actual_mtime_secs = dest_meta
            .modified()
            .expect("dest modified")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("unix epoch")
            .as_secs();
        assert_eq!(actual_mtime_secs, expected_mtime_secs as u64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(dest_meta.permissions().mode() & 0o777, 0o600);
        }

        // 2. Subsequent seed for same existing non-empty file returns "exists" WITHOUT overwriting!
        let other = b"{\"overwrite\":true}\n";
        let other_sha = sha256_hex(other);
        let st_exists = mgr
            .seed_home_file_chunk(
                "sess-seed",
                rel,
                0,
                other.len() as u64,
                &other_sha,
                None,
                &BASE64_STD.encode(other),
                true,
            )
            .expect("existing file must return exists");
        assert_eq!(st_exists, "exists");
        assert_eq!(
            fs::read(&dest).expect("original preserved"),
            payload,
            "existing VM session file MUST NEVER be overwritten"
        );

        // 2b. Even an existing 0-byte regular file MUST return "exists" and NEVER be overwritten!
        let zero_rel = ".claude/projects/-workspace/empty-existing.jsonl";
        let zero_dest = home_dir.join(zero_rel);
        fs::write(&zero_dest, b"").expect("create 0-byte dest");
        let st_zero = mgr
            .seed_home_file_chunk(
                "sess-seed",
                zero_rel,
                0,
                other.len() as u64,
                &other_sha,
                None,
                &BASE64_STD.encode(other),
                true,
            )
            .expect("existing 0-byte file must return exists");
        assert_eq!(st_zero, "exists");
        assert_eq!(
            fs::read(&zero_dest).expect("0-byte file preserved"),
            b"",
            "existing 0-byte destination file MUST NEVER be replaced"
        );

        // 2c. Offset mismatch reports the real expected offset and discards staging.
        let off_rel = ".claude/projects/-workspace/bad-offset.jsonl";
        assert_eq!(
            mgr.seed_home_file_chunk(
                "sess-seed",
                off_rel,
                0,
                20,
                "",
                None,
                &BASE64_STD.encode(&b"0123456789"[..]),
                false,
            )
            .expect("chunk 0"),
            "chunk_ok"
        );
        let off_err = mgr
            .seed_home_file_chunk(
                "sess-seed",
                off_rel,
                5,
                20,
                &other_sha,
                None,
                &BASE64_STD.encode(&b"abcdefghij"[..]),
                true,
            )
            .expect_err("non-contiguous offset must fail");
        assert!(
            off_err.to_string().contains("expected offset 10, got 5"),
            "expected diagnostic with expected offset 10, got: {off_err}"
        );

        // 2d. Negative mtime_secs is rejected fail-closed without leaving destination file.
        let neg_rel = ".claude/projects/-workspace/neg-mtime.jsonl";
        let neg_err = mgr
            .seed_home_file_chunk(
                "sess-seed",
                neg_rel,
                0,
                other.len() as u64,
                &other_sha,
                Some(-42),
                &BASE64_STD.encode(other),
                true,
            )
            .expect_err("negative mtime must fail");
        assert!(neg_err.to_string().contains("negative mtime_secs"));
        assert!(!home_dir.join(neg_rel).exists());

        // 3. SHA-256 mismatch is rejected and leaves no partial file behind.
        let bad_rel = ".claude/projects/-workspace/bad-sha.jsonl";
        let bad_res = mgr.seed_home_file_chunk(
            "sess-seed",
            bad_rel,
            0,
            other.len() as u64,
            &"0".repeat(64),
            None,
            &BASE64_STD.encode(other),
            true,
        );
        assert!(bad_res.is_err(), "SHA-256 mismatch must fail");
        assert!(!home_dir.join(bad_rel).exists());

        // 4. Disallowed paths (traversal, credentials, settings, non-session dirs) fail closed!
        for bad_path in [
            "../etc/passwd",
            ".claude/settings.json",
            ".claude/credentials.json",
            ".claude/projects/other-proj/foo.jsonl",
            ".codex/auth.json",
            ".ssh/id_ed25519",
            ".claude/projects/-workspace/.hidden.jsonl",
        ] {
            let err = mgr.seed_home_file_chunk(
                "sess-seed",
                bad_path,
                0,
                other.len() as u64,
                &other_sha,
                None,
                &BASE64_STD.encode(other),
                true,
            );
            assert!(
                err.is_err(),
                "disallowed seed path '{bad_path}' MUST be rejected"
            );
        }

        mgr.drain_all_sessions(500).await;
    }

    #[test]
    fn seed_guest_agent_home_defaults_immediately_prunes_zero_byte_jsonl_when_alone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let tools_dir = tmp.path().join("tools");
        let proj = home_dir.join(".claude/projects/-workspace");
        fs::create_dir_all(&proj).expect("mkdir");
        fs::create_dir_all(&tools_dir).expect("mkdir tools");
        let empty_jsonl = proj.join("crashed-zero.jsonl");
        let live_jsonl = proj.join("healthy.jsonl");
        fs::write(&empty_jsonl, b"").expect("write 0-byte");
        fs::write(&live_jsonl, b"{\"type\":\"user\"}\n").expect("write healthy");
        let ops = MockGuestOsOps::new();

        // When sibling sessions are active (`allow_empty_prune = false`), preserve fresh 0-byte files.
        seed_guest_agent_home_defaults(
            &home_dir,
            &tools_dir,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            false,
        );
        assert!(empty_jsonl.exists());

        // When no sibling sessions exist (`allow_empty_prune = true`), immediately heal 0-byte crash debris!
        seed_guest_agent_home_defaults(
            &home_dir,
            &tools_dir,
            "claude",
            1000,
            1000,
            NamespaceMode::Simulated,
            &ops,
            true,
        );
        assert!(
            !empty_jsonl.exists(),
            "fresh 0-byte crash debris must be pruned before seeding/launching when no siblings exist"
        );
        assert!(live_jsonl.exists(), "non-empty session must be preserved");
    }

    #[test]
    fn unpreserved_phantom_unknown_inventory_never_cleans_up_on_first_ack() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sessions_base = tmp.path().join("sessions");
        let ops = Arc::new(MockGuestOsOps::new());
        let status_reg = Arc::new(StatusRegistry::new());
        let watchdog = Arc::new(FuseWatchdog::new(
            tmp.path().join("fusectl"),
            tmp.path().join("mountinfo"),
            Arc::clone(&ops) as Arc<dyn GuestOsOps>,
        ));
        let (exit_tx, _exit_rx) = mpsc::channel(4);
        let mgr = SessionManager::new(
            sessions_base.clone(),
            NamespaceMode::Simulated,
            1000,
            1000,
            ops,
            status_reg,
            watchdog,
            exit_tx,
        );

        let paths = mgr
            .prepare_session_dirs("sess-unknown-inv", Some(".claude/projects"))
            .expect("dirs");
        let phantom_dir = paths.session_phantom_dir.clone().expect("phantom dir");
        let file1 = PathBuf::from("-workspace/a.jsonl");
        let file2 = PathBuf::from("-workspace/b.jsonl");

        // Simulate failed initial reconciliation (`pending_known = false`, empty set).
        mgr.shared_phantoms
            .unpreserved
            .lock()
            .expect("lock")
            .insert(
                "sess-unknown-inv".to_string(),
                UnpreservedPhantom {
                    session_id: "sess-unknown-inv".to_string(),
                    paths,
                    phantom_dir,
                    mount_relpath: ".claude/projects".to_string(),
                    pending_rel_paths: BTreeSet::new(),
                    pending_known: false,
                },
            );

        // ACKing a file while `pending_known == false` MUST NOT remove or clean up the entry!
        mgr.mark_unpreserved_file_recovered("sess-unknown-inv", &file1);
        assert!(
            mgr.has_unpreserved_phantoms(),
            "unknown inventory MUST NOT clean up on first ACK"
        );

        // Registering the full rescanned inventory enables staged cleanup ONLY after the FINAL file!
        let mut full = BTreeSet::new();
        full.insert(file1.clone());
        full.insert(file2.clone());
        mgr.set_unpreserved_pending_paths("sess-unknown-inv", full);

        mgr.mark_unpreserved_file_recovered("sess-unknown-inv", &file1);
        assert!(
            mgr.has_unpreserved_phantoms(),
            "phantom MUST stay retained while file2 is still pending"
        );

        mgr.mark_unpreserved_file_recovered("sess-unknown-inv", &file2);
        assert!(
            !mgr.has_unpreserved_phantoms(),
            "phantom MUST release once the final known pending file is durably ACKed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn p1_45_truncated_workflow_sync_never_prunes_existing_managed_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let gen1_dir = tmp.path().join("gen-1");
        let gen2_dir = tmp.path().join("gen-2");
        fs::create_dir_all(home_dir.join(".claude/skills/alpha")).unwrap();
        fs::create_dir_all(gen1_dir.join(".claude/skills/alpha")).unwrap();
        fs::create_dir_all(gen1_dir.join(".claude/skills/beta")).unwrap();
        fs::create_dir_all(gen2_dir.join(".claude/skills/alpha")).unwrap();

        fs::write(
            gen1_dir.join(".claude/skills/alpha/SKILL.md"),
            b"# Alpha 1\n",
        )
        .unwrap();
        fs::write(gen1_dir.join(".claude/skills/beta/SKILL.md"), b"# Beta 1\n").unwrap();
        fs::write(
            gen2_dir.join(".claude/skills/alpha/SKILL.md"),
            b"# Alpha 2\n",
        )
        .unwrap();

        let ops = MockGuestOsOps::new();
        let gen1_paths = vec![
            PathBuf::from(".claude/skills/alpha/SKILL.md"),
            PathBuf::from(".claude/skills/beta/SKILL.md"),
        ];
        let _ = project_workflow_assets_to_home_dir_with_truncation(
            &home_dir,
            &gen1_dir,
            "claude",
            1,
            &gen1_paths,
            false,
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        let beta_dst = home_dir.join(".claude/skills/beta/SKILL.md");
        assert_eq!(fs::read(&beta_dst).unwrap(), b"# Beta 1\n");

        // Gen 2 is truncated (frame cap omitted beta): beta MUST NOT be pruned!
        let gen2_paths = vec![PathBuf::from(".claude/skills/alpha/SKILL.md")];
        let _ = project_workflow_assets_to_home_dir_with_truncation(
            &home_dir,
            &gen2_dir,
            "claude",
            2,
            &gen2_paths,
            true,
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert_eq!(
            fs::read(home_dir.join(".claude/skills/alpha/SKILL.md")).unwrap(),
            b"# Alpha 2\n"
        );
        assert!(
            beta_dst.is_file(),
            "truncated workflow generation MUST preserve previously managed files"
        );
        assert_eq!(fs::read(&beta_dst).unwrap(), b"# Beta 1\n");

        // R9 P1-06: Raw legacy `87434fb` wire JSON omitting `truncated` decodes
        // to `truncated: None` -> `preserve_existing_managed = (None != Some(false))`
        // == `true`, so beta STILL MUST NOT be pruned!
        let legacy_env = berth_protocol::ControlEnvelope::decode_json_bytes(
            br#"{"id":9,"payload":{"type":"workflow_asset_sync","session_id":"s","generation":3,"files":[]}}"#,
        )
        .expect("decode legacy workflow sync");
        let preserve_legacy = match legacy_env.payload {
            berth_protocol::ControlMessage::WorkflowAssetSync { truncated, .. } => {
                assert_eq!(truncated, None);
                truncated != Some(false)
            }
            other => panic!("unexpected payload: {other:?}"),
        };
        assert!(preserve_legacy);
        let _ = project_workflow_assets_to_home_dir_with_truncation(
            &home_dir,
            &gen2_dir,
            "claude",
            3,
            &gen2_paths,
            preserve_legacy,
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert!(
            beta_dst.is_file(),
            "legacy workflow sync omitting `truncated` MUST NOT prune previously managed beta"
        );

        // Modern explicitly complete generation (`Some(false)`) DOES prune stale beta!
        let _ = project_workflow_assets_to_home_dir_with_truncation(
            &home_dir,
            &gen2_dir,
            "claude",
            4,
            &gen2_paths,
            false,
            NamespaceMode::Simulated,
            1000,
            1000,
            &ops,
        );
        assert!(
            !beta_dst.exists(),
            "explicitly complete generation (`truncated: Some(false)`) MUST prune stale beta"
        );
    }

    #[test]
    fn p1_04_is_valid_guest_statusline_entry_rejects_broken_and_accepts_existing_scripts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(tools_dir.join("statusline")).unwrap();
        fs::create_dir_all(home_dir.join(".claude")).unwrap();
        fs::write(tools_dir.join("statusline/claude.py"), b"print('ok')\n").unwrap();

        let valid = serde_json::json!({
            "type": "command",
            "command": "python3 -B /opt/tools/statusline/claude.py"
        });
        assert!(is_valid_guest_statusline_entry(
            &valid, &home_dir, &tools_dir
        ));

        let missing_script = serde_json::json!({
            "type": "command",
            "command": "python3 -B /opt/tools/statusline/missing.py"
        });
        assert!(!is_valid_guest_statusline_entry(
            &missing_script,
            &home_dir,
            &tools_dir
        ));

        let missing_home_script = serde_json::json!({
            "type": "command",
            "command": "sh /home/dev/.claude/deleted-statusline.sh"
        });
        assert!(!is_valid_guest_statusline_entry(
            &missing_home_script,
            &home_dir,
            &tools_dir
        ));

        let wrong_type = serde_json::json!({
            "type": "invalid",
            "command": "python3 -B /opt/tools/statusline/claude.py"
        });
        assert!(!is_valid_guest_statusline_entry(
            &wrong_type,
            &home_dir,
            &tools_dir
        ));

        // P2-02: Quoted script paths with spaces and directory arguments MUST be accepted!
        fs::write(home_dir.join(".claude/my script.py"), b"print('ok')\n").unwrap();
        let quoted_with_dir_arg = serde_json::json!({
            "type": "command",
            "command": "python3 -B \"/home/dev/.claude/my script.py\" --dir /tmp"
        });
        assert!(is_valid_guest_statusline_entry(
            &quoted_with_dir_arg,
            &home_dir,
            &tools_dir
        ));

        // R9 P2-10: Workspace-private scripts (mounted later) and pipelines without
        // whitespace around `|` MUST be preserved instead of replaced!
        let ws_script = serde_json::json!({
            "type": "command",
            "command": "bash /workspace/.claude/statusline.sh"
        });
        assert!(is_valid_guest_statusline_entry(
            &ws_script, &home_dir, &tools_dir
        ));
        let tight_pipe = serde_json::json!({
            "type": "command",
            "command": "python3 -B /opt/tools/statusline/claude.py|head -n 1"
        });
        assert!(is_valid_guest_statusline_entry(
            &tight_pipe,
            &home_dir,
            &tools_dir
        ));
        // R10-P2-09: Leading redirections (`</dev/null bash /workspace/...`) MUST be accepted!
        let leading_redir = serde_json::json!({
            "type": "command",
            "command": "</dev/null bash /workspace/.claude/statusline.sh"
        });
        assert!(is_valid_guest_statusline_entry(
            &leading_redir,
            &home_dir,
            &tools_dir
        ));
    }
}
