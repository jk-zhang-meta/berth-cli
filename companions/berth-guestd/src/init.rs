//! Linux Micro-VM early bootstrap (`/sbin/init`) and OS syscall abstraction.
//!
//! All guest-visible paths are strictly neutral (zero product-identifying
//! strings anywhere in guest paths or environment variables). Low-level Linux
//! syscalls are isolated behind [`GuestOsOps`] so both the real PID 1 bootstrap
//! and unit/integration tests share the exact same mount table and lifecycle
//! logic without requiring root privileges.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::{BitOr, BitOrAssign};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

/// Strictly neutral runtime paths exposed inside the Micro-VM guest.
pub const GUEST_SYS_STATE_DIR: &str = "/run/sys-state";
pub const GUEST_QUOTA_PATH: &str = "/run/sys-state/quota.json";
pub const GUEST_WORKSTATION_PATH: &str = "/run/sys-state/workstation.json";
pub const GUEST_WORKSTATION_PROMPT_PATH: &str = "/run/sys-state/workstation-prompt.txt";
pub const GUEST_WORKSTATION_ID_PATH: &str = "/run/sys-state/workstation_id";
pub const GUEST_WORKSTATION_KNOWN_HOSTS_PATH: &str = "/run/sys-state/workstation_known_hosts";
pub const GUEST_WORKFLOW_ASSETS_DIR: &str = "/run/sys-state/workflow";
pub const GUEST_INBOX_DIR: &str = "/tmp/inbox";
pub const GUEST_TOOLS_DIR: &str = "/opt/tools";
pub const GUEST_HOME_DIR: &str = "/home/dev";
pub const GUEST_WORKSPACE_DIR: &str = "/workspace";
pub const GUEST_WORKSTATION_MNT_DIR: &str = "/mnt/workstation";
pub const GUEST_SESSIONS_STAGE_DIR: &str = "/run/.rt";
pub const GUEST_RESOLV_CONF_PATH: &str = "/run/resolv.conf";
pub const FUSE_CONNECTIONS_ROOT: &str = "/sys/fs/fuse/connections";
pub const PROC_MOUNTINFO_PATH: &str = "/proc/self/mountinfo";

/// Strictly neutral guest hostname and default DNS resolver content.
pub const GUEST_HOSTNAME: &str = "devbox";
pub const GUEST_RESOLV_CONF_CONTENT: &str = "nameserver 10.200.0.1\n";

/// Candidate block devices probed on real Linux boot (Hyper-V HCS SCSI vs Virtio).
pub const TOOLS_DEVICE_CANDIDATES: &[&str] = &["/dev/sdb", "/dev/vdb"];
pub const HOME_DEVICE_CANDIDATES: &[&str] = &["/dev/sdc", "/dev/vdc"];

/// Default timeout for polling real `/dev` block device nodes during early boot.
pub const DEFAULT_DEVICE_POLL_TIMEOUT: Duration = Duration::from_secs(3);

/// All guest-visible path constants checked by neutrality tests.
pub const GUEST_NEUTRAL_PATHS: &[&str] = &[
    GUEST_SYS_STATE_DIR,
    GUEST_QUOTA_PATH,
    GUEST_WORKSTATION_PATH,
    GUEST_WORKSTATION_PROMPT_PATH,
    GUEST_WORKSTATION_ID_PATH,
    GUEST_WORKSTATION_KNOWN_HOSTS_PATH,
    GUEST_WORKFLOW_ASSETS_DIR,
    GUEST_INBOX_DIR,
    GUEST_TOOLS_DIR,
    GUEST_HOME_DIR,
    GUEST_WORKSPACE_DIR,
    GUEST_WORKSTATION_MNT_DIR,
    GUEST_SESSIONS_STAGE_DIR,
    GUEST_RESOLV_CONF_PATH,
    FUSE_CONNECTIONS_ROOT,
    PROC_MOUNTINFO_PATH,
];

/// Returns `true` if a guest-visible path or environment key violates the
/// guest neutrality invariant by containing a forbidden brand identifier.
#[must_use]
pub fn contains_forbidden_guest_brand(value: &str) -> bool {
    value.to_ascii_lowercase().contains("berth")
}

/// Errors produced during Linux guest bootstrap and OS operations.
#[derive(Debug, Error)]
pub enum InitError {
    #[error("failed to create directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("mount failed ({source_dev} -> {target}, fstype={fstype:?}): {reason}")]
    Mount {
        source_dev: String,
        target: PathBuf,
        fstype: Option<String>,
        reason: String,
    },

    #[error("umount failed for {target}: {reason}")]
    Umount { target: PathBuf, reason: String },

    #[error("chown failed for {path} ({uid}:{gid}): {reason}")]
    Chown {
        path: PathBuf,
        uid: u32,
        gid: u32,
        reason: String,
    },

    #[error("chmod failed for {path} ({mode:#o}): {reason}")]
    Chmod {
        path: PathBuf,
        mode: u32,
        reason: String,
    },

    #[error("sysfs write failed for {path}: {source}")]
    SysfsWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("swap setup failed for {device}: {reason}")]
    SwapSetup { device: PathBuf, reason: String },

    #[error("filesystem format ({fstype}) failed for {device}: {reason}")]
    FormatFs {
        device: PathBuf,
        fstype: String,
        reason: String,
    },

    #[error("set hostname '{hostname}' failed: {reason}")]
    SetHostname { hostname: String, reason: String },

    #[error("failed to write runtime file {path}: {source}")]
    WriteFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("namespace isolation failed: {reason}")]
    Unshare { reason: String },

    #[error("tun interface operation failed ({ifname}): {reason}")]
    Tun { ifname: String, reason: String },

    #[error("fstrim failed for {mount_point}: {reason}")]
    Fstrim {
        mount_point: PathBuf,
        reason: String,
    },

    #[error("signal {signal} to pid {pid} failed: {reason}")]
    Signal {
        pid: u32,
        signal: i32,
        reason: String,
    },

    #[error("guest neutrality violation: {0}")]
    NeutralityViolation(String),

    #[error("operation not supported on this platform: {0}")]
    Unsupported(&'static str),
}

/// Platform-independent mount flag bitmask mapped to Linux `MS_*` constants.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MountFlags(u64);

impl MountFlags {
    pub const NONE: Self = Self(0);
    pub const RDONLY: Self = Self(1 << 0);
    pub const NOSUID: Self = Self(1 << 1);
    pub const NODEV: Self = Self(1 << 2);
    pub const NOEXEC: Self = Self(1 << 3);
    pub const BIND: Self = Self(1 << 4);
    pub const REC: Self = Self(1 << 5);
    pub const PRIVATE: Self = Self(1 << 6);
    pub const REMOUNT: Self = Self(1 << 7);
    pub const RELATIME: Self = Self(1 << 8);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }
}

impl BitOr for MountFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MountFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl fmt::Debug for MountFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: &[(MountFlags, &str)] = &[
            (MountFlags::RDONLY, "RDONLY"),
            (MountFlags::NOSUID, "NOSUID"),
            (MountFlags::NODEV, "NODEV"),
            (MountFlags::NOEXEC, "NOEXEC"),
            (MountFlags::BIND, "BIND"),
            (MountFlags::REC, "REC"),
            (MountFlags::PRIVATE, "PRIVATE"),
            (MountFlags::REMOUNT, "REMOUNT"),
            (MountFlags::RELATIME, "RELATIME"),
        ];
        f.write_str("MountFlags(")?;
        if self.0 == 0 {
            f.write_str("NONE")?;
        } else {
            let mut first = true;
            for (flag, name) in NAMES {
                if self.contains(*flag) {
                    if !first {
                        f.write_str("|")?;
                    }
                    f.write_str(name)?;
                    first = false;
                }
            }
        }
        f.write_str(")")
    }
}

/// Declarative mount operation passed to [`GuestOsOps::mount`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub source: String,
    pub target: PathBuf,
    pub fstype: Option<String>,
    pub flags: MountFlags,
    pub options: Option<String>,
}

/// Configuration for optional `zram` swap setup during early boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZramConfig {
    pub enabled: bool,
    pub device_index: u32,
    pub disksize_bytes: u64,
    pub comp_algorithm: String,
}

impl Default for ZramConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            device_index: 0,
            disksize_bytes: 512 * 1024 * 1024,
            comp_algorithm: "zstd".to_string(),
        }
    }
}

/// Early boot configuration for the Linux Micro-VM init sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfig {
    /// Filesystem root prefix (`/` on real Linux VM, temp dir in tests).
    pub root_prefix: PathBuf,
    /// Block device or tag for Layer 2 read-only `/opt/tools`.
    pub tools_device: String,
    pub tools_fstype: String,
    /// Block device for Layer 3 read-write `/home/dev`.
    pub home_device: String,
    pub home_fstype: String,
    /// Optional zram compressed swap configuration.
    pub zram: ZramConfig,
    /// Unprivileged guest user UID/GID owning `/home/dev`.
    pub dev_uid: u32,
    pub dev_gid: u32,
    /// `tmpfs` size cap for `/run` in MiB.
    pub run_tmpfs_size_mb: u32,
    /// `tmpfs` size cap for `/tmp` in MiB.
    pub tmp_tmpfs_size_mb: u32,
    /// Maximum time to poll `/dev` for Layer 2 / Layer 3 block devices on real Linux boot.
    pub device_poll_timeout: Duration,
}

impl Default for BootConfig {
    fn default() -> Self {
        Self {
            root_prefix: PathBuf::from("/"),
            tools_device: "/dev/vdb".to_string(),
            tools_fstype: "ext4".to_string(),
            home_device: "/dev/vdc".to_string(),
            home_fstype: "ext4".to_string(),
            zram: ZramConfig::default(),
            dev_uid: 1000,
            dev_gid: 1000,
            run_tmpfs_size_mb: 64,
            tmp_tmpfs_size_mb: 256,
            device_poll_timeout: DEFAULT_DEVICE_POLL_TIMEOUT,
        }
    }
}

impl BootConfig {
    fn resolve(&self, abs_guest_path: &str) -> PathBuf {
        let rel = abs_guest_path.trim_start_matches('/');
        if self.root_prefix == Path::new("/") {
            PathBuf::from(abs_guest_path)
        } else {
            self.root_prefix.join(rel)
        }
    }
}

/// Summary returned after [`bootstrap_guest`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapReport {
    pub mounts_applied: Vec<PathBuf>,
    pub zram_activated: bool,
    pub sys_state_dir: PathBuf,
    pub tools_dir: PathBuf,
    pub home_dir: PathBuf,
}

/// Abstracted OS operations implemented by [`LinuxGuestOsOps`] and [`MockGuestOsOps`].
pub trait GuestOsOps: Send + Sync {
    fn ensure_dir(&self, path: &Path, mode: u32) -> Result<(), InitError>;
    fn mount(&self, spec: &MountSpec) -> Result<(), InitError>;
    fn umount(&self, target: &Path, detach: bool, force: bool) -> Result<(), InitError>;
    fn umount_in_namespace(
        &self,
        target: &Path,
        detach: bool,
        force: bool,
        namespace_pid: Option<u32>,
        namespace_path: Option<&Path>,
    ) -> Result<(), InitError> {
        let _ = (namespace_pid, namespace_path);
        self.umount(target, detach, force)
    }
    fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), InitError>;
    fn chmod(&self, path: &Path, mode: u32) -> Result<(), InitError>;
    fn write_sysfs(&self, path: &Path, value: &str) -> Result<(), InitError>;
    fn mkswap_and_swapon(&self, device: &Path) -> Result<(), InitError>;
    /// Returns `true` ONLY after positively confirming the block device starts
    /// with an all-zero header (unformatted freshly provisioned disk).
    /// Defaults to `Ok(false)` (fail-closed) so recoverable mount failures can
    /// NEVER trigger destructive `mkfs.ext4` over existing user data.
    fn is_blank_block_device(&self, device: &Path) -> Result<bool, InitError> {
        let _ = device;
        Ok(false)
    }
    fn format_ext4(&self, device: &Path) -> Result<(), InitError> {
        let _ = device;
        Err(InitError::Unsupported("mkfs.ext4 requires Linux"))
    }
    fn set_hostname(&self, hostname: &str) -> Result<(), InitError> {
        let _ = hostname;
        Ok(())
    }
    fn write_runtime_file(&self, path: &Path, content: &[u8], mode: u32) -> Result<(), InitError> {
        let _ = (path, content, mode);
        Ok(())
    }
    fn unshare_mnt_net(&self) -> Result<(), InitError>;
    fn configure_tun_interface(
        &self,
        ifname: &str,
        ipv4_cidr: &str,
        mtu: u32,
    ) -> Result<(), InitError>;
    fn fstrim(&self, mount_point: &Path) -> Result<u64, InitError>;
    fn sync_fs(&self) {}
    fn send_signal(&self, pid: u32, signal: i32) -> Result<(), InitError>;
    fn path_exists(&self, path: &Path) -> bool;
}

/// Executes the Linux Micro-VM early boot sequence via `ops`.
///
/// Mounts kernel virtual filesystems (`proc`, `sysfs`, `devtmpfs`, `devpts`,
/// `fusectl`), tmpfs volumes (`/run`, `/tmp`), makes root propagation private
/// for per-session `CLONE_NEWNS` isolation, configures optional `zram` swap,
/// mounts Layer 2 `/opt/tools` read-only and Layer 3 `/home/dev` read-write,
/// and creates root-owned `0755` `/run/sys-state`.
pub fn bootstrap_guest(
    ops: &dyn GuestOsOps,
    cfg: &BootConfig,
) -> Result<BootstrapReport, InitError> {
    for p in GUEST_NEUTRAL_PATHS {
        if contains_forbidden_guest_brand(p) {
            return Err(InitError::NeutralityViolation(format!(
                "guest path contains forbidden identifier: {p}"
            )));
        }
    }

    let mut mounts_applied = Vec::new();

    // 1. Core virtual filesystems.
    let proc_dir = cfg.resolve("/proc");
    ops.ensure_dir(&proc_dir, 0o555)?;
    ops.mount(&MountSpec {
        source: "proc".to_string(),
        target: proc_dir.clone(),
        fstype: Some("proc".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        options: None,
    })?;
    mounts_applied.push(proc_dir);

    let sys_dir = cfg.resolve("/sys");
    ops.ensure_dir(&sys_dir, 0o555)?;
    ops.mount(&MountSpec {
        source: "sysfs".to_string(),
        target: sys_dir.clone(),
        fstype: Some("sysfs".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        options: None,
    })?;
    mounts_applied.push(sys_dir);

    let dev_dir = cfg.resolve("/dev");
    ops.ensure_dir(&dev_dir, 0o755)?;
    ops.mount(&MountSpec {
        source: "devtmpfs".to_string(),
        target: dev_dir.clone(),
        fstype: Some("devtmpfs".to_string()),
        flags: MountFlags::NOSUID,
        options: Some("mode=0755".to_string()),
    })?;
    mounts_applied.push(dev_dir);

    let devpts_dir = cfg.resolve("/dev/pts");
    ops.ensure_dir(&devpts_dir, 0o755)?;
    ops.mount(&MountSpec {
        source: "devpts".to_string(),
        target: devpts_dir.clone(),
        fstype: Some("devpts".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NOEXEC,
        options: Some("gid=5,mode=0620,ptmxmode=0666".to_string()),
    })?;
    mounts_applied.push(devpts_dir);

    let shm_dir = cfg.resolve("/dev/shm");
    ops.ensure_dir(&shm_dir, 0o1777)?;
    ops.mount(&MountSpec {
        source: "tmpfs".to_string(),
        target: shm_dir.clone(),
        fstype: Some("tmpfs".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NODEV,
        options: Some("mode=1777".to_string()),
    })?;
    mounts_applied.push(shm_dir);

    // Mount fusectl so FuseWatchdog can abort stuck FUSE connections via
    // /sys/fs/fuse/connections/<id>/abort.
    let fusectl_dir = cfg.resolve(FUSE_CONNECTIONS_ROOT);
    ops.ensure_dir(&fusectl_dir, 0o755)?;
    if let Err(err) = ops.mount(&MountSpec {
        source: "fusectl".to_string(),
        target: fusectl_dir.clone(),
        fstype: Some("fusectl".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        options: None,
    }) {
        warn!(error = %err, "fusectl mount unavailable; continuing bootstrap");
    } else {
        mounts_applied.push(fusectl_dir);
    }

    let is_real_root = cfg.root_prefix == Path::new("/");

    // 2. Runtime tmpfs mounts (/run and /tmp).
    let run_dir = cfg.resolve("/run");
    ops.ensure_dir(&run_dir, 0o755)?;
    ops.mount(&MountSpec {
        source: "tmpfs".to_string(),
        target: run_dir.clone(),
        fstype: Some("tmpfs".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NODEV,
        options: Some(format!("mode=0755,size={}M", cfg.run_tmpfs_size_mb)),
    })?;
    mounts_applied.push(run_dir);

    if is_real_root {
        if let Err(err) = ops.set_hostname(GUEST_HOSTNAME) {
            warn!(hostname = GUEST_HOSTNAME, error = %err, "failed to set guest hostname; continuing");
        }
        let resolv_path = cfg.resolve(GUEST_RESOLV_CONF_PATH);
        if let Err(err) =
            ops.write_runtime_file(&resolv_path, GUEST_RESOLV_CONF_CONTENT.as_bytes(), 0o644)
        {
            warn!(path = %resolv_path.display(), error = %err, "failed to write resolv.conf; continuing");
        }
    }

    let tmp_dir = cfg.resolve("/tmp");
    ops.ensure_dir(&tmp_dir, 0o1777)?;
    ops.mount(&MountSpec {
        source: "tmpfs".to_string(),
        target: tmp_dir.clone(),
        fstype: Some("tmpfs".to_string()),
        flags: MountFlags::NOSUID | MountFlags::NODEV,
        options: Some(format!("mode=1777,size={}M", cfg.tmp_tmpfs_size_mb)),
    })?;
    mounts_applied.push(tmp_dir);

    // 3. Privatize mount propagation so per-session CLONE_NEWNS bind mounts
    // cannot leak into sibling sessions or back to the root mount namespace.
    let root_dir = cfg.root_prefix.clone();
    ops.mount(&MountSpec {
        source: String::new(),
        target: root_dir,
        fstype: None,
        flags: MountFlags::REC | MountFlags::PRIVATE,
        options: None,
    })?;

    // 4. Optional zram swap activation.
    let zram_activated = setup_zram_swap(ops, cfg)?;

    // 5. Layer 2: read-only /opt/tools mount (auto-detect HCS SCSI /dev/sdb vs Virtio /dev/vdb
    //    and EROFS vs ext4 in real Linux root mode).
    let tools_dir = cfg.resolve(GUEST_TOOLS_DIR);
    ops.ensure_dir(&tools_dir, 0o755)?;
    let tools_dev = if is_real_root {
        resolve_block_device(
            ops,
            &cfg.tools_device,
            TOOLS_DEVICE_CANDIDATES,
            cfg.device_poll_timeout,
        )
    } else {
        cfg.tools_device.clone()
    };
    mount_tools_layer(ops, cfg, is_real_root, &tools_dev, &tools_dir)?;
    mounts_applied.push(tools_dir.clone());
    if is_real_root {
        let tools_bin = tools_dir.join("bin");
        if ops.path_exists(&tools_bin) {
            debug!(path = %tools_bin.display(), "Layer 2 /opt/tools/bin available on PATH");
        }
    }

    // 6. Layer 3: read-write /home/dev persistent account volume (auto-detect HCS SCSI /dev/sdc
    //    vs Virtio /dev/vdc, and auto-format brand-new blank ext4 volumes on real Linux boot).
    let home_dir = cfg.resolve(GUEST_HOME_DIR);
    ops.ensure_dir(&home_dir, 0o750)?;
    let home_dev = if is_real_root {
        resolve_block_device(
            ops,
            &cfg.home_device,
            HOME_DEVICE_CANDIDATES,
            cfg.device_poll_timeout,
        )
    } else {
        cfg.home_device.clone()
    };
    let home_mount_options =
        (is_real_root && cfg.home_fstype == "ext4").then(|| "nodelalloc,commit=2".to_string());
    let home_mount_spec = MountSpec {
        source: home_dev.clone(),
        target: home_dir.clone(),
        fstype: Some(cfg.home_fstype.clone()),
        flags: MountFlags::NOSUID | MountFlags::NODEV | MountFlags::RELATIME,
        options: home_mount_options,
    };
    if let Err(first_err) = ops.mount(&home_mount_spec) {
        let home_dev_path = Path::new(&home_dev);
        if is_real_root && cfg.home_fstype == "ext4" && ops.path_exists(home_dev_path) {
            if ops.is_blank_block_device(home_dev_path)? {
                warn!(
                    device = %home_dev,
                    error = %first_err,
                    "initial mount of verified-blank home volume failed; formatting fresh ext4 filesystem"
                );
                ops.format_ext4(home_dev_path)?;
                if let Err(post_fmt_err) = ops.mount(&home_mount_spec) {
                    let fallback_spec = MountSpec {
                        options: None,
                        ..home_mount_spec.clone()
                    };
                    ops.mount(&fallback_spec).map_err(|_| post_fmt_err)?;
                }
            } else {
                // Non-blank disk: if the kernel rejected `nodelalloc,commit=2`, retry once
                // with default mount options before failing closed.
                let mut mounted_fallback = false;
                if home_mount_spec.options.is_some() {
                    let fallback_spec = MountSpec {
                        options: None,
                        ..home_mount_spec.clone()
                    };
                    if ops.mount(&fallback_spec).is_ok() {
                        warn!(
                            device = %home_dev,
                            error = %first_err,
                            "ext4 mount with nodelalloc,commit=2 failed; mounted with default options"
                        );
                        mounted_fallback = true;
                    }
                }
                if !mounted_fallback {
                    tracing::error!(
                        device = %home_dev,
                        error = %first_err,
                        "refusing to run mkfs.ext4 on non-blank home disk after mount failure"
                    );
                    return Err(InitError::FormatFs {
                        device: home_dev_path.to_path_buf(),
                        fstype: cfg.home_fstype.clone(),
                        reason: format!(
                            "refusing to format non-blank home volume after mount failure: {first_err}"
                        ),
                    });
                }
            }
        } else {
            return Err(first_err);
        }
    }
    ops.chown(&home_dir, cfg.dev_uid, cfg.dev_gid)?;
    ops.chmod(&home_dir, 0o750)?;
    if is_real_root {
        let ssh_dir = home_dir.join(".ssh");
        if let Err(err) = ops
            .ensure_dir(&ssh_dir, 0o700)
            .and_then(|()| ops.chown(&ssh_dir, cfg.dev_uid, cfg.dev_gid))
        {
            warn!(path = %ssh_dir.display(), error = %err, "failed to prepare guest .ssh directory");
        }
    }
    mounts_applied.push(home_dir.clone());

    // 7. Neutral runtime directories and root-owned 0755 /run/sys-state.
    let sys_state_dir = cfg.resolve(GUEST_SYS_STATE_DIR);
    ops.ensure_dir(&sys_state_dir, 0o755)?;
    ops.chown(&sys_state_dir, 0, 0)?;
    ops.chmod(&sys_state_dir, 0o755)?;

    let sessions_stage_dir = cfg.resolve(GUEST_SESSIONS_STAGE_DIR);
    ops.ensure_dir(&sessions_stage_dir, 0o700)?;
    ops.chown(&sessions_stage_dir, 0, 0)?;
    if is_real_root {
        // Dedicated private tmpfs for per-session staging trees so each session's
        // `CLONE_NEWNS` setup can detach `/run/.rt` cleanly with `MNT_DETACH`,
        // keeping sibling staging paths absent from `/proc/self/mountinfo`.
        ops.mount(&MountSpec {
            source: "tmpfs".to_string(),
            target: sessions_stage_dir.clone(),
            fstype: Some("tmpfs".to_string()),
            flags: MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            options: Some("mode=0700,size=8M,nr_inodes=1024".to_string()),
        })?;
        ops.chown(&sessions_stage_dir, 0, 0)?;
        ops.chmod(&sessions_stage_dir, 0o700)?;
    }

    let inbox_dir = cfg.resolve(GUEST_INBOX_DIR);
    ops.ensure_dir(&inbox_dir, 0o755)?;

    let workspace_dir = cfg.resolve(GUEST_WORKSPACE_DIR);
    ops.ensure_dir(&workspace_dir, 0o755)?;

    let workstation_dir = cfg.resolve(GUEST_WORKSTATION_MNT_DIR);
    ops.ensure_dir(&workstation_dir, 0o755)?;

    info!(
        mounts = mounts_applied.len(),
        zram_activated,
        sys_state = %sys_state_dir.display(),
        "guest early bootstrap complete"
    );

    Ok(BootstrapReport {
        mounts_applied,
        zram_activated,
        sys_state_dir,
        tools_dir,
        home_dir,
    })
}

fn resolve_block_device(
    ops: &dyn GuestOsOps,
    configured: &str,
    candidates: &[&str],
    poll_timeout: Duration,
) -> String {
    let probe_once = || -> Option<String> {
        if ops.path_exists(Path::new(configured)) {
            return Some(configured.to_string());
        }
        for &cand in candidates {
            if cand != configured && ops.path_exists(Path::new(cand)) {
                return Some(cand.to_string());
            }
        }
        None
    };

    if let Some(found) = probe_once() {
        return found;
    }
    if poll_timeout.is_zero() {
        return configured.to_string();
    }

    let deadline = Instant::now() + poll_timeout;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        if let Some(found) = probe_once() {
            info!(device = %found, configured, "detected guest block device after polling");
            return found;
        }
    }

    warn!(
        configured,
        ?candidates,
        "block device did not appear within poll timeout; proceeding with configured path"
    );
    configured.to_string()
}

fn mount_tools_layer(
    ops: &dyn GuestOsOps,
    cfg: &BootConfig,
    is_real_root: bool,
    tools_dev: &str,
    tools_dir: &Path,
) -> Result<(), InitError> {
    let mut fstypes: Vec<&str> = Vec::with_capacity(3);
    if is_real_root {
        fstypes.push(cfg.tools_fstype.as_str());
        if !fstypes.contains(&"ext4") {
            fstypes.push("ext4");
        }
        if !fstypes.contains(&"erofs") {
            fstypes.push("erofs");
        }
    } else {
        fstypes.push(cfg.tools_fstype.as_str());
    }

    let mut last_err = None;
    for fstype in fstypes {
        let spec = MountSpec {
            source: tools_dev.to_string(),
            target: tools_dir.to_path_buf(),
            fstype: Some(fstype.to_string()),
            flags: MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
            options: None,
        };
        match ops.mount(&spec) {
            Ok(()) => {
                debug!(device = tools_dev, fstype, "mounted Layer 2 /opt/tools");
                return Ok(());
            }
            Err(err) => {
                debug!(
                    device = tools_dev,
                    fstype,
                    error = %err,
                    "Layer 2 /opt/tools mount attempt failed"
                );
                last_err = Some(err);
            }
        }
    }

    Err(last_err.expect("at least one fstype candidate"))
}

fn setup_zram_swap(ops: &dyn GuestOsOps, cfg: &BootConfig) -> Result<bool, InitError> {
    if !cfg.zram.enabled || cfg.zram.disksize_bytes == 0 {
        return Ok(false);
    }

    let zram_name = format!("zram{}", cfg.zram.device_index);
    let sys_zram = cfg.resolve(&format!("/sys/block/{zram_name}"));
    if !ops.path_exists(&sys_zram) {
        debug!(path = %sys_zram.display(), "zram sysfs node absent; skipping swap setup");
        return Ok(false);
    }

    let comp_path = sys_zram.join("comp_algorithm");
    if let Err(err) = ops.write_sysfs(&comp_path, &cfg.zram.comp_algorithm) {
        warn!(
            path = %comp_path.display(),
            algo = %cfg.zram.comp_algorithm,
            error = %err,
            "failed to set zram compression algorithm; using kernel default"
        );
    }

    let size_path = sys_zram.join("disksize");
    ops.write_sysfs(&size_path, &cfg.zram.disksize_bytes.to_string())?;

    let dev_zram = cfg.resolve(&format!("/dev/{zram_name}"));
    ops.mkswap_and_swapon(&dev_zram)?;
    Ok(true)
}

/// Flushes all dirty filesystem buffers and cleanly unmounts (or remounts
/// read-only if still busy) `home_dir` so the persistent `ext4` superblock is
/// committed clean (`needs_recovery` cleared) BEFORE the VM powers off.
pub fn sync_and_unmount_home(ops: &dyn GuestOsOps, home_dir: &Path) -> bool {
    ops.sync_fs();
    let clean_unmounted = match ops.umount(home_dir, false, false) {
        Ok(()) => true,
        Err(umount_err) => {
            warn!(
                home = %home_dir.display(),
                error = %umount_err,
                "clean umount of guest home failed; attempting read-only remount to flush ext4 journal"
            );
            let remount_ro = MountSpec {
                source: String::new(),
                target: home_dir.to_path_buf(),
                fstype: None,
                flags: MountFlags::REMOUNT | MountFlags::RDONLY,
                options: None,
            };
            match ops.mount(&remount_ro) {
                Ok(()) => true,
                Err(remount_err) => {
                    warn!(
                        home = %home_dir.display(),
                        error = %remount_err,
                        "read-only remount of guest home failed; relying on sync(2)"
                    );
                    false
                }
            }
        }
    };
    ops.sync_fs();
    clean_unmounted
}

/// Real Linux syscall implementation of [`GuestOsOps`].
#[derive(Debug, Default)]
pub struct LinuxGuestOsOps;

#[cfg(target_os = "linux")]
mod linux_sys {
    #![allow(unsafe_code)]

    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use super::{
        InitError, LinuxGuestOsOps, ManagedPidRegistry, MountFlags, MountSpec, ReapSummary,
        ReapedExitStatus, global_pid_registry,
    };

    fn umount_current_ns(target: &Path, detach: bool, force: bool) -> Result<(), InitError> {
        let target_c = path_to_cstring(target).map_err(|e| InitError::Umount {
            target: target.to_path_buf(),
            reason: e.to_string(),
        })?;
        let mut flags: libc::c_int = 0;
        if detach {
            flags |= libc::MNT_DETACH;
        }
        if force {
            flags |= libc::MNT_FORCE;
        }
        // SAFETY: `target_c` is a valid NUL-terminated path.
        let rc = unsafe { libc::umount2(target_c.as_ptr(), flags) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        // Already unmounted or absent mountpoint is idempotent.
        if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
            return Ok(());
        }
        Err(InitError::Umount {
            target: target.to_path_buf(),
            reason: err.to_string(),
        })
    }

    #[repr(C)]
    struct FstrimRange {
        start: u64,
        len: u64,
        minlen: u64,
    }

    // Linux `_IOWR('X', 121, struct fstrim_range)` = 0xC0185879.
    const FITRIM_IOCTL: libc::Ioctl = 0xC018_5879_u32 as libc::Ioctl;

    fn path_to_cstring(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))
    }

    fn resolve_system_tool(name: &str) -> String {
        for dir in ["/sbin", "/usr/sbin", "/usr/bin", "/bin"] {
            let candidate = format!("{dir}/{name}");
            if Path::new(&candidate).exists() {
                return candidate;
            }
        }
        name.to_string()
    }

    pub(crate) fn mount_flags_to_linux(flags: MountFlags) -> libc::c_ulong {
        let mut raw: libc::c_ulong = 0;
        if flags.contains(MountFlags::RDONLY) {
            raw |= libc::MS_RDONLY;
        }
        if flags.contains(MountFlags::NOSUID) {
            raw |= libc::MS_NOSUID;
        }
        if flags.contains(MountFlags::NODEV) {
            raw |= libc::MS_NODEV;
        }
        if flags.contains(MountFlags::NOEXEC) {
            raw |= libc::MS_NOEXEC;
        }
        if flags.contains(MountFlags::BIND) {
            raw |= libc::MS_BIND;
        }
        if flags.contains(MountFlags::REC) {
            raw |= libc::MS_REC;
        }
        if flags.contains(MountFlags::PRIVATE) {
            raw |= libc::MS_PRIVATE;
        }
        if flags.contains(MountFlags::REMOUNT) {
            raw |= libc::MS_REMOUNT;
        }
        if flags.contains(MountFlags::RELATIME) {
            raw |= libc::MS_RELATIME;
        }
        raw
    }

    /// Kernel virtual filesystem magic numbers where `chmod(2)` on pre-existing
    /// kernel-managed mountpoints (e.g., `/sys/fs/fuse/connections` on `sysfs`
    /// prior to mounting `fusectl`) legitimately returns `EPERM`/`EOPNOTSUPP`.
    const PROC_SUPER_MAGIC: u64 = 0x9fa0;
    const SYSFS_MAGIC: u64 = 0x6265_6572;
    const FUSECTL_SUPER_MAGIC: u64 = 0x6573_5543;
    const EROFS_SUPER_MAGIC: u64 = 0xe0f5_e1e2;

    pub(super) fn is_readonly_or_kernel_vfs(path: &Path) -> bool {
        let Ok(path_c) = path_to_cstring(path) else {
            return false;
        };
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `path_c` is a valid NUL-terminated C string and `st` is valid
        // writable memory for `libc::statfs`.
        if unsafe { libc::statfs(path_c.as_ptr(), &mut st) } != 0 {
            return false;
        }
        let f_type = st.f_type as u64;
        matches!(
            f_type,
            PROC_SUPER_MAGIC | SYSFS_MAGIC | FUSECTL_SUPER_MAGIC | EROFS_SUPER_MAGIC
        )
    }

    impl super::GuestOsOps for LinuxGuestOsOps {
        fn ensure_dir(&self, path: &Path, mode: u32) -> Result<(), InitError> {
            if path.is_dir() {
                // On a read-only rootfs (EROFS/dm-verity), pre-baked mountpoint
                // directories return EROFS on chmod(2); on kernel virtual
                // filesystems (e.g., `/sys/fs/fuse/connections` inside `sysfs`
                // before `fusectl` is mounted), chmod(2) returns EPERM/EOPNOTSUPP.
                // Never suppress EPERM/EACCES on regular writable filesystems.
                match fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
                    Ok(()) => return Ok(()),
                    Err(err)
                        if err.raw_os_error() == Some(libc::EROFS)
                            || (matches!(
                                err.raw_os_error(),
                                Some(libc::EPERM | libc::EOPNOTSUPP)
                            ) && is_readonly_or_kernel_vfs(path)) =>
                    {
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(InitError::Chmod {
                            path: path.to_path_buf(),
                            mode,
                            reason: err.to_string(),
                        });
                    }
                }
            }
            fs::create_dir_all(path).map_err(|source| InitError::CreateDir {
                path: path.to_path_buf(),
                source,
            })?;
            self.chmod(path, mode)
        }

        fn mount(&self, spec: &MountSpec) -> Result<(), InitError> {
            let source_c = if spec.source.is_empty() {
                None
            } else {
                Some(
                    CString::new(spec.source.as_str()).map_err(|_| InitError::Mount {
                        source_dev: spec.source.clone(),
                        target: spec.target.clone(),
                        fstype: spec.fstype.clone(),
                        reason: "source contains interior NUL".to_string(),
                    })?,
                )
            };
            let target_c = path_to_cstring(&spec.target).map_err(|e| InitError::Mount {
                source_dev: spec.source.clone(),
                target: spec.target.clone(),
                fstype: spec.fstype.clone(),
                reason: e.to_string(),
            })?;
            let fstype_c = match &spec.fstype {
                Some(ft) => Some(CString::new(ft.as_str()).map_err(|_| InitError::Mount {
                    source_dev: spec.source.clone(),
                    target: spec.target.clone(),
                    fstype: spec.fstype.clone(),
                    reason: "fstype contains interior NUL".to_string(),
                })?),
                None => None,
            };
            let opts_c = match &spec.options {
                Some(opts) => Some(CString::new(opts.as_str()).map_err(|_| InitError::Mount {
                    source_dev: spec.source.clone(),
                    target: spec.target.clone(),
                    fstype: spec.fstype.clone(),
                    reason: "options contain interior NUL".to_string(),
                })?),
                None => None,
            };

            let raw_flags = mount_flags_to_linux(spec.flags);
            // SAFETY: All CStrings live for the duration of the syscall and
            // null pointers are permitted by Linux mount(2) for omitted fields.
            let rc = unsafe {
                libc::mount(
                    source_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                    target_c.as_ptr(),
                    fstype_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                    raw_flags,
                    opts_c
                        .as_ref()
                        .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            // PID 1 boot: initramfs may already have mounted /proc, /sys, or /dev.
            if err.raw_os_error() == Some(libc::EBUSY)
                && matches!(
                    spec.fstype.as_deref(),
                    Some("proc" | "sysfs" | "devtmpfs" | "devpts" | "fusectl")
                )
            {
                return Ok(());
            }
            Err(InitError::Mount {
                source_dev: spec.source.clone(),
                target: spec.target.clone(),
                fstype: spec.fstype.clone(),
                reason: err.to_string(),
            })
        }

        fn umount(&self, target: &Path, detach: bool, force: bool) -> Result<(), InitError> {
            umount_current_ns(target, detach, force)
        }

        fn umount_in_namespace(
            &self,
            target: &Path,
            detach: bool,
            force: bool,
            namespace_pid: Option<u32>,
            namespace_path: Option<&Path>,
        ) -> Result<(), InitError> {
            let resolved_ns = match (namespace_path, namespace_pid) {
                (Some(p), _) => Some(p.to_path_buf()),
                (None, Some(pid)) if pid > 0 => {
                    Some(std::path::PathBuf::from(format!("/proc/{pid}/ns/mnt")))
                }
                _ => None,
            };
            let Some(ns_path) = resolved_ns else {
                return umount_current_ns(target, detach, force);
            };
            let target_owned = target.to_path_buf();
            std::thread::spawn(move || {
                let ns_c = path_to_cstring(&ns_path).map_err(|e| InitError::Umount {
                    target: target_owned.clone(),
                    reason: format!("invalid mount namespace path {}: {e}", ns_path.display()),
                })?;
                // SAFETY: Opening `/proc/<pid>/ns/mnt` read-only with O_CLOEXEC.
                let ns_raw = unsafe { libc::open(ns_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                if ns_raw < 0 {
                    let err = io::Error::last_os_error();
                    // If the session process/namespace already vanished, the private
                    // mount namespace has already been torn down by the kernel.
                    if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) {
                        return Ok(());
                    }
                    return Err(InitError::Umount {
                        target: target_owned.clone(),
                        reason: format!("open {} failed: {err}", ns_path.display()),
                    });
                }
                // SAFETY: `ns_raw` is a newly opened valid fd.
                let ns_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(ns_raw) };
                // SAFETY: Entering the target mount namespace on this short-lived worker thread only.
                if unsafe { libc::setns(ns_fd.as_raw_fd(), libc::CLONE_NEWNS) } < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) {
                        return Ok(());
                    }
                    return Err(InitError::Umount {
                        target: target_owned.clone(),
                        reason: format!("setns({}, CLONE_NEWNS) failed: {err}", ns_path.display()),
                    });
                }
                umount_current_ns(&target_owned, detach, force)
            })
            .join()
            .map_err(|_| InitError::Umount {
                target: target.to_path_buf(),
                reason: "namespace umount helper thread panicked".to_string(),
            })?
        }

        fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), InitError> {
            let path_c = path_to_cstring(path).map_err(|e| InitError::Chown {
                path: path.to_path_buf(),
                uid,
                gid,
                reason: e.to_string(),
            })?;
            // SAFETY: `path_c` is a valid NUL-terminated path.
            let rc = unsafe { libc::chown(path_c.as_ptr(), uid, gid) };
            if rc == 0 {
                Ok(())
            } else {
                Err(InitError::Chown {
                    path: path.to_path_buf(),
                    uid,
                    gid,
                    reason: io::Error::last_os_error().to_string(),
                })
            }
        }

        fn chmod(&self, path: &Path, mode: u32) -> Result<(), InitError> {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| {
                InitError::Chmod {
                    path: path.to_path_buf(),
                    mode,
                    reason: err.to_string(),
                }
            })
        }

        fn write_sysfs(&self, path: &Path, value: &str) -> Result<(), InitError> {
            fs::write(path, value.as_bytes()).map_err(|source| InitError::SysfsWrite {
                path: path.to_path_buf(),
                source,
            })
        }

        fn mkswap_and_swapon(&self, device: &Path) -> Result<(), InitError> {
            let mkswap_bin = resolve_system_tool("mkswap");
            let status = Command::new(&mkswap_bin)
                .arg(device)
                .status()
                .map_err(|err| InitError::SwapSetup {
                    device: device.to_path_buf(),
                    reason: format!("failed to spawn mkswap: {err}"),
                })?;
            if !status.success() {
                return Err(InitError::SwapSetup {
                    device: device.to_path_buf(),
                    reason: format!("mkswap exited with {status}"),
                });
            }
            let dev_c = path_to_cstring(device).map_err(|e| InitError::SwapSetup {
                device: device.to_path_buf(),
                reason: e.to_string(),
            })?;
            // SAFETY: `dev_c` is a valid NUL-terminated path to the swap block device.
            let rc = unsafe { libc::swapon(dev_c.as_ptr(), 0) };
            if rc == 0 {
                Ok(())
            } else {
                Err(InitError::SwapSetup {
                    device: device.to_path_buf(),
                    reason: io::Error::last_os_error().to_string(),
                })
            }
        }

        fn is_blank_block_device(&self, device: &Path) -> Result<bool, InitError> {
            use std::io::{Read as _, Seek as _, SeekFrom};
            // Verify a freshly provisioned disk by confirming:
            // 1. The entire first 1 MiB (MBR, GPT, primary ext4 superblock at
            //    offset 1024..2048, and early block-group descriptors) reads
            //    full-length with zero short-read tolerance and is 100% zeros.
            // 2. If the device is >= 129 MiB, ext4 backup superblock #1
            //    (block 32768 * 4096 = 128 MiB, 8 KiB window) is also 100% zeros.
            const HEADER_LEN: usize = 1024 * 1024;
            const BACKUP_SB_OFFSET: u64 = 32_768 * 4_096;
            const BACKUP_SB_LEN: usize = 8_192;
            let mut file = std::fs::File::open(device).map_err(|err| InitError::FormatFs {
                device: device.to_path_buf(),
                fstype: "ext4".to_string(),
                reason: format!("failed to open device to verify blank state: {err}"),
            })?;
            let mut buf = vec![0u8; HEADER_LEN];
            if file.read_exact(&mut buf).is_err() {
                return Ok(false);
            }
            if !buf.iter().all(|&b| b == 0) {
                return Ok(false);
            }
            if let Ok(dev_len) = file.seek(SeekFrom::End(0))
                && dev_len >= BACKUP_SB_OFFSET + BACKUP_SB_LEN as u64
            {
                if file.seek(SeekFrom::Start(BACKUP_SB_OFFSET)).is_err() {
                    return Ok(false);
                }
                let mut sb_buf = [0u8; BACKUP_SB_LEN];
                if file.read_exact(&mut sb_buf).is_err() || !sb_buf.iter().all(|&b| b == 0) {
                    return Ok(false);
                }
            }
            Ok(true)
        }

        fn format_ext4(&self, device: &Path) -> Result<(), InitError> {
            let mkfs_bin = resolve_system_tool("mkfs.ext4");
            let output = Command::new(&mkfs_bin)
                .args(["-F", "-q"])
                .arg(device)
                .output()
                .map_err(|err| InitError::FormatFs {
                    device: device.to_path_buf(),
                    fstype: "ext4".to_string(),
                    reason: format!("failed to spawn {mkfs_bin}: {err}"),
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(InitError::FormatFs {
                    device: device.to_path_buf(),
                    fstype: "ext4".to_string(),
                    reason: format!("mkfs.ext4 exited with {}: {}", output.status, stderr.trim()),
                });
            }
            Ok(())
        }

        fn set_hostname(&self, hostname: &str) -> Result<(), InitError> {
            if super::contains_forbidden_guest_brand(hostname) {
                return Err(InitError::NeutralityViolation(format!(
                    "guest hostname contains forbidden identifier: {hostname}"
                )));
            }
            // SAFETY: `hostname.as_ptr()` is valid for `hostname.len()` readable bytes.
            let rc = unsafe { libc::sethostname(hostname.as_ptr().cast(), hostname.len()) };
            if rc == 0 {
                Ok(())
            } else {
                Err(InitError::SetHostname {
                    hostname: hostname.to_string(),
                    reason: io::Error::last_os_error().to_string(),
                })
            }
        }

        fn write_runtime_file(
            &self,
            path: &Path,
            content: &[u8],
            mode: u32,
        ) -> Result<(), InitError> {
            fs::write(path, content).map_err(|source| InitError::WriteFile {
                path: path.to_path_buf(),
                source,
            })?;
            self.chmod(path, mode)
        }

        fn unshare_mnt_net(&self) -> Result<(), InitError> {
            // SAFETY: unshare(2) takes only bitmask flags.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET) };
            if rc == 0 {
                Ok(())
            } else {
                Err(InitError::Unshare {
                    reason: io::Error::last_os_error().to_string(),
                })
            }
        }

        fn configure_tun_interface(
            &self,
            ifname: &str,
            ipv4_cidr: &str,
            mtu: u32,
        ) -> Result<(), InitError> {
            let add = Command::new("ip")
                .args(["addr", "add", ipv4_cidr, "dev", ifname])
                .status()
                .map_err(|e| InitError::Tun {
                    ifname: ifname.to_string(),
                    reason: format!("ip addr add failed: {e}"),
                })?;
            if !add.success() {
                return Err(InitError::Tun {
                    ifname: ifname.to_string(),
                    reason: format!("ip addr add exited with {add}"),
                });
            }
            let up = Command::new("ip")
                .args(["link", "set", "dev", ifname, "mtu", &mtu.to_string(), "up"])
                .status()
                .map_err(|e| InitError::Tun {
                    ifname: ifname.to_string(),
                    reason: format!("ip link set up failed: {e}"),
                })?;
            if !up.success() {
                return Err(InitError::Tun {
                    ifname: ifname.to_string(),
                    reason: format!("ip link set up exited with {up}"),
                });
            }
            Ok(())
        }

        fn fstrim(&self, mount_point: &Path) -> Result<u64, InitError> {
            let file = OpenOptions::new()
                .read(true)
                .open(mount_point)
                .map_err(|e| InitError::Fstrim {
                    mount_point: mount_point.to_path_buf(),
                    reason: e.to_string(),
                })?;
            let mut range = FstrimRange {
                start: 0,
                len: u64::MAX,
                minlen: 0,
            };
            // SAFETY: `file` is a valid open directory fd and `range` matches
            // Linux `struct fstrim_range` for `FITRIM`.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), FITRIM_IOCTL, &mut range) };
            if rc == 0 {
                return Ok(range.len);
            }
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY)) {
                return Ok(0);
            }
            Err(InitError::Fstrim {
                mount_point: mount_point.to_path_buf(),
                reason: err.to_string(),
            })
        }

        fn sync_fs(&self) {
            // SAFETY: sync(2) takes no arguments and flushes kernel dirty buffers.
            unsafe {
                libc::sync();
            }
        }

        fn send_signal(&self, pid: u32, signal: i32) -> Result<(), InitError> {
            let pid_t = libc::pid_t::try_from(pid).map_err(|_| InitError::Signal {
                pid,
                signal,
                reason: "pid out of range".to_string(),
            })?;
            // SAFETY: kill(2) sends a signal to the target process.
            let rc = unsafe { libc::kill(pid_t, signal) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            Err(InitError::Signal {
                pid,
                signal,
                reason: err.to_string(),
            })
        }

        fn path_exists(&self, path: &Path) -> bool {
            path.exists()
        }
    }

    fn decode_wait_status(pid: u32, status: libc::c_int) -> ReapedExitStatus {
        if libc::WIFEXITED(status) {
            ReapedExitStatus {
                pid,
                exit_code: libc::WEXITSTATUS(status),
                signal: None,
            }
        } else if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            ReapedExitStatus {
                pid,
                exit_code: 128 + sig,
                signal: Some(sig),
            }
        } else {
            ReapedExitStatus {
                pid,
                exit_code: 1,
                signal: None,
            }
        }
    }

    /// Reaps exited zombie children in coordination with `registry`.
    ///
    /// If `waitpid(-1, WNOHANG)` reaps a PID registered as managed by
    /// `SessionManager` (or `LinuxSshfsMountRunner`), its exact exit code and
    /// signal are delivered into `registry` rather than lost/stolen from the
    /// owner's `wait()`.
    pub fn reap_zombies_with_registry(registry: &ManagedPidRegistry) -> ReapSummary {
        let mut summary = ReapSummary::default();
        loop {
            let _guard = registry.lock_spawn();
            let mut status: libc::c_int = 0;
            // SAFETY: non-blocking waitpid(-1, &status, WNOHANG).
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
            let decoded = decode_wait_status(pid as u32, status);
            if registry.deliver_exit_locked(decoded) {
                summary.managed_reaped += 1;
            } else {
                registry.record_orphan_reaped();
                summary.orphaned_reaped += 1;
            }
        }
        summary
    }

    /// Reaps any exited zombie children when `berth-guestd` runs as PID 1,
    /// delivering managed child exit statuses safely to `SessionManager` and
    /// returning the count of orphaned (unmanaged) zombies reaped.
    pub fn reap_zombies() -> usize {
        reap_zombies_with_registry(global_pid_registry()).orphaned_reaped
    }

    static HOME_UNMOUNTED_FOR_POWEROFF: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Records that PID 1 has already cleanly unmounted (or remounted RO)
    /// `/home/dev` during graceful `Shutdown`, avoiding a redundant second
    /// `umount("/home/dev")` warning during `power_off_vm()`.
    pub fn mark_home_unmounted() {
        HOME_UNMOUNTED_FOR_POWEROFF.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Cleanly syncs filesystems, ensures `/home/dev` is unmounted or read-only,
    /// and powers off the Micro-VM when PID 1 finishes graceful shutdown
    /// (avoiding kernel `Attempted to kill init!` panic and dirty `ext4` journals).
    pub fn power_off_vm() {
        if !HOME_UNMOUNTED_FOR_POWEROFF.load(std::sync::atomic::Ordering::Acquire) {
            let _ =
                super::sync_and_unmount_home(&LinuxGuestOsOps, Path::new(super::GUEST_HOME_DIR));
        }
        // SAFETY: Valid Linux sync(2) + reboot(LINUX_REBOOT_CMD_POWER_OFF) syscalls for PID 1.
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
    }
}

/// Exit status captured for a managed child process by the coordinated reaper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReapedExitStatus {
    pub pid: u32,
    pub exit_code: i32,
    pub signal: Option<i32>,
}

/// Counts returned by [`reap_zombies_with_registry`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReapSummary {
    pub orphaned_reaped: usize,
    pub managed_reaped: usize,
}

#[derive(Default)]
struct ManagedPidState {
    waiters: BTreeMap<u32, Option<oneshot::Sender<ReapedExitStatus>>>,
    reaped_statuses: BTreeMap<u32, ReapedExitStatus>,
}

/// Process-wide registry coordinating PID-1 zombie reaping with live
/// `SessionManager` (and `sshfs`) child waiters so `waitpid(-1)` NEVER steals
/// or drops exit statuses from managed children.
#[derive(Default)]
pub struct ManagedPidRegistry {
    spawn_lock: Mutex<()>,
    state: Mutex<ManagedPidState>,
    orphaned_reaped_total: AtomicUsize,
}

impl ManagedPidRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record_orphan_reaped(&self) {
        self.orphaned_reaped_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Total number of unmanaged/orphaned child processes reaped via this registry.
    #[must_use]
    pub fn total_orphaned_reaped(&self) -> usize {
        self.orphaned_reaped_total.load(Ordering::Relaxed)
    }

    /// Acquires the brief spawn/reap serialization guard so a newly spawned
    /// managed child is always registered before `waitpid(-1)` can observe it.
    pub fn lock_spawn(&self) -> MutexGuard<'_, ()> {
        self.spawn_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Registers a managed child PID (while holding [`Self::lock_spawn`]) and
    /// returns a `oneshot::Receiver` that fires if the central PID-1 reaper
    /// collects this child's exit status before `child.wait()`.
    #[must_use]
    pub fn register_locked(&self, pid: u32) -> oneshot::Receiver<ReapedExitStatus> {
        let (tx, rx) = oneshot::channel();
        if pid > 0 {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            st.reaped_statuses.remove(&pid);
            st.waiters.insert(pid, Some(tx));
        }
        rx
    }

    /// Returns `true` if `pid` is currently tracked as a managed child.
    #[must_use]
    pub fn is_managed(&self, pid: u32) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .waiters
            .contains_key(&pid)
    }

    /// Delivers a centrally reaped exit status for `status.pid` if it is a
    /// managed child. Returns `true` if `status.pid` was managed.
    pub fn deliver_exit_locked(&self, status: ReapedExitStatus) -> bool {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tx = {
            let Some(slot) = st.waiters.get_mut(&status.pid) else {
                return false;
            };
            slot.take()
        };
        st.reaped_statuses.insert(status.pid, status);
        if let Some(tx) = tx {
            let _ = tx.send(status);
        }
        true
    }

    /// Returns (without removing) a centrally reaped status for `pid`, if any.
    #[must_use]
    pub fn peek_reaped_status(&self, pid: u32) -> Option<ReapedExitStatus> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reaped_statuses
            .get(&pid)
            .copied()
    }

    /// Takes a centrally reaped status for `pid`, if any.
    #[must_use]
    pub fn take_reaped_status(&self, pid: u32) -> Option<ReapedExitStatus> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reaped_statuses
            .remove(&pid)
    }

    /// Unregisters `pid` once its owner has observed exit and finalized cleanup.
    pub fn unregister(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.waiters.remove(&pid);
        st.reaped_statuses.remove(&pid);
    }
}

/// Returns the shared process-wide [`ManagedPidRegistry`] used by
/// [`reap_zombies`] and [`crate::session::SessionManager`].
#[must_use]
pub fn global_pid_registry() -> &'static Arc<ManagedPidRegistry> {
    static REGISTRY: OnceLock<Arc<ManagedPidRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Arc::new(ManagedPidRegistry::new()))
}

#[cfg(target_os = "linux")]
pub use linux_sys::{mark_home_unmounted, power_off_vm, reap_zombies, reap_zombies_with_registry};

#[cfg(not(target_os = "linux"))]
pub fn mark_home_unmounted() {}

#[cfg(not(target_os = "linux"))]
pub fn power_off_vm() {}

#[cfg(not(target_os = "linux"))]
pub fn reap_zombies_with_registry(_registry: &ManagedPidRegistry) -> ReapSummary {
    ReapSummary::default()
}

#[cfg(not(target_os = "linux"))]
pub fn reap_zombies() -> usize {
    0
}

#[cfg(not(target_os = "linux"))]
impl GuestOsOps for LinuxGuestOsOps {
    fn ensure_dir(&self, path: &Path, _mode: u32) -> Result<(), InitError> {
        std::fs::create_dir_all(path).map_err(|source| InitError::CreateDir {
            path: path.to_path_buf(),
            source,
        })
    }

    fn mount(&self, _spec: &MountSpec) -> Result<(), InitError> {
        Err(InitError::Unsupported("mount requires Linux"))
    }

    fn umount(&self, _target: &Path, _detach: bool, _force: bool) -> Result<(), InitError> {
        Err(InitError::Unsupported("umount requires Linux"))
    }

    fn chown(&self, _path: &Path, _uid: u32, _gid: u32) -> Result<(), InitError> {
        Err(InitError::Unsupported("chown requires Linux"))
    }

    fn chmod(&self, _path: &Path, _mode: u32) -> Result<(), InitError> {
        Err(InitError::Unsupported("chmod requires Linux"))
    }

    fn write_sysfs(&self, path: &Path, value: &str) -> Result<(), InitError> {
        std::fs::write(path, value.as_bytes()).map_err(|source| InitError::SysfsWrite {
            path: path.to_path_buf(),
            source,
        })
    }

    fn mkswap_and_swapon(&self, _device: &Path) -> Result<(), InitError> {
        Err(InitError::Unsupported("swapon requires Linux"))
    }

    fn unshare_mnt_net(&self) -> Result<(), InitError> {
        Err(InitError::Unsupported("unshare requires Linux"))
    }

    fn configure_tun_interface(
        &self,
        _ifname: &str,
        _ipv4_cidr: &str,
        _mtu: u32,
    ) -> Result<(), InitError> {
        Err(InitError::Unsupported("tun setup requires Linux"))
    }

    fn fstrim(&self, _mount_point: &Path) -> Result<u64, InitError> {
        Err(InitError::Unsupported("fstrim requires Linux"))
    }

    fn send_signal(&self, _pid: u32, _signal: i32) -> Result<(), InitError> {
        Err(InitError::Unsupported("signal requires Linux"))
    }

    fn path_exists(&self, path: &Path) -> bool {
        path.exists()
    }
}

/// Tuple recorded by [`MockGuestOsOps::umount_namespace_calls`].
pub type NamespaceUmountCall = (PathBuf, bool, bool, Option<u32>, Option<PathBuf>);

/// Recorded operation captured by [`MockGuestOsOps`] for deterministic tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsOpRecord {
    EnsureDir {
        path: PathBuf,
        mode: u32,
    },
    Mount(MountSpec),
    Umount {
        target: PathBuf,
        detach: bool,
        force: bool,
    },
    UmountInNamespace {
        target: PathBuf,
        detach: bool,
        force: bool,
        namespace_pid: Option<u32>,
        namespace_path: Option<PathBuf>,
    },
    Chown {
        path: PathBuf,
        uid: u32,
        gid: u32,
    },
    Chmod {
        path: PathBuf,
        mode: u32,
    },
    WriteSysfs {
        path: PathBuf,
        value: String,
    },
    MkswapSwapon {
        device: PathBuf,
    },
    FormatExt4 {
        device: PathBuf,
    },
    SetHostname {
        hostname: String,
    },
    WriteRuntimeFile {
        path: PathBuf,
        content: Vec<u8>,
        mode: u32,
    },
    UnshareMntNet,
    ConfigureTun {
        ifname: String,
        ipv4_cidr: String,
        mtu: u32,
    },
    Fstrim {
        mount_point: PathBuf,
    },
    SyncFs,
    SendSignal {
        pid: u32,
        signal: i32,
    },
}

#[derive(Default)]
struct MockState {
    ops: Vec<OsOpRecord>,
    existing_paths: BTreeSet<PathBuf>,
    strict_virtual_paths: bool,
    sysfs_values: BTreeMap<PathBuf, String>,
    create_real_dirs: bool,
    fstrim_bytes: u64,
    fail_mount_targets: BTreeSet<PathBuf>,
    fail_mount_once_targets: BTreeSet<PathBuf>,
    fail_mount_fstypes: BTreeSet<(PathBuf, String)>,
    fail_umount_targets: BTreeSet<PathBuf>,
    blank_devices: BTreeSet<PathBuf>,
    fail_tun_reason: Option<String>,
}

/// In-memory (and optionally temp-dir-backed) [`GuestOsOps`] test double.
pub struct MockGuestOsOps {
    state: Mutex<MockState>,
}

impl Default for MockGuestOsOps {
    fn default() -> Self {
        Self::new()
    }
}

impl MockGuestOsOps {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockState::default()),
        }
    }

    /// Enables real directory creation on disk when `ensure_dir` is called.
    #[must_use]
    pub fn with_real_dirs(self) -> Self {
        self.state.lock().expect("mock lock").create_real_dirs = true;
        self
    }

    /// Restricts `path_exists` strictly to virtual paths added via
    /// [`Self::add_existing_path`] (never falling back to the host filesystem).
    #[must_use]
    pub fn with_strict_virtual_paths(self) -> Self {
        self.state.lock().expect("mock lock").strict_virtual_paths = true;
        self
    }

    /// Configures simulated trimmed bytes returned by `fstrim`.
    #[must_use]
    pub fn with_fstrim_bytes(self, bytes: u64) -> Self {
        self.state.lock().expect("mock lock").fstrim_bytes = bytes;
        self
    }

    /// Marks a virtual path (e.g. `/sys/block/zram0`) as existing.
    pub fn add_existing_path(&self, path: impl Into<PathBuf>) {
        self.state
            .lock()
            .expect("mock lock")
            .existing_paths
            .insert(path.into());
    }

    /// Marks a virtual block device as verified all-zero (eligible for first-boot format).
    pub fn add_blank_device(&self, path: impl Into<PathBuf>) {
        self.state
            .lock()
            .expect("mock lock")
            .blank_devices
            .insert(path.into());
    }

    /// Injects a mount failure for a specific target path.
    pub fn fail_mount_at(&self, target: impl Into<PathBuf>) {
        self.state
            .lock()
            .expect("mock lock")
            .fail_mount_targets
            .insert(target.into());
    }

    /// Injects a one-shot mount failure for `target` (succeeds on the retry).
    pub fn fail_mount_once_at(&self, target: impl Into<PathBuf>) {
        self.state
            .lock()
            .expect("mock lock")
            .fail_mount_once_targets
            .insert(target.into());
    }

    /// Injects a mount failure only for a specific `(target, fstype)` pair.
    pub fn fail_mount_fstype(&self, target: impl Into<PathBuf>, fstype: impl Into<String>) {
        self.state
            .lock()
            .expect("mock lock")
            .fail_mount_fstypes
            .insert((target.into(), fstype.into()));
    }

    /// Injects an unmount failure for a specific target path.
    pub fn fail_umount_at(&self, target: impl Into<PathBuf>) {
        self.state
            .lock()
            .expect("mock lock")
            .fail_umount_targets
            .insert(target.into());
    }

    /// Clears a previously injected unmount failure for `target`.
    pub fn clear_fail_umount_at(&self, target: &Path) {
        self.state
            .lock()
            .expect("mock lock")
            .fail_umount_targets
            .remove(target);
    }

    /// Injects a `configure_tun_interface` failure (or clears when `None`).
    pub fn set_tun_failure(&self, reason: Option<String>) {
        self.state.lock().expect("mock lock").fail_tun_reason = reason;
    }

    /// Returns a snapshot of every recorded OS operation in order.
    #[must_use]
    pub fn records(&self) -> Vec<OsOpRecord> {
        self.state.lock().expect("mock lock").ops.clone()
    }

    /// Returns the last value written to a sysfs path.
    #[must_use]
    pub fn sysfs_value(&self, path: &Path) -> Option<String> {
        self.state
            .lock()
            .expect("mock lock")
            .sysfs_values
            .get(path)
            .cloned()
    }

    /// Returns all `fstrim` mount points invoked so far.
    #[must_use]
    pub fn fstrim_calls(&self) -> Vec<PathBuf> {
        self.state
            .lock()
            .expect("mock lock")
            .ops
            .iter()
            .filter_map(|op| match op {
                OsOpRecord::Fstrim { mount_point } => Some(mount_point.clone()),
                _ => None,
            })
            .collect()
    }

    /// Returns how many times `sync_fs()` was invoked.
    #[must_use]
    pub fn sync_fs_count(&self) -> usize {
        self.state
            .lock()
            .expect("mock lock")
            .ops
            .iter()
            .filter(|op| matches!(op, OsOpRecord::SyncFs))
            .count()
    }

    /// Returns all `umount` operations recorded so far (including namespace-targeted umounts).
    #[must_use]
    pub fn umount_calls(&self) -> Vec<(PathBuf, bool, bool)> {
        self.state
            .lock()
            .expect("mock lock")
            .ops
            .iter()
            .filter_map(|op| match op {
                OsOpRecord::Umount {
                    target,
                    detach,
                    force,
                }
                | OsOpRecord::UmountInNamespace {
                    target,
                    detach,
                    force,
                    ..
                } => Some((target.clone(), *detach, *force)),
                _ => None,
            })
            .collect()
    }

    /// Returns all namespace-targeted `umount` operations recorded so far.
    #[must_use]
    pub fn umount_namespace_calls(&self) -> Vec<NamespaceUmountCall> {
        self.state
            .lock()
            .expect("mock lock")
            .ops
            .iter()
            .filter_map(|op| match op {
                OsOpRecord::UmountInNamespace {
                    target,
                    detach,
                    force,
                    namespace_pid,
                    namespace_path,
                } => Some((
                    target.clone(),
                    *detach,
                    *force,
                    *namespace_pid,
                    namespace_path.clone(),
                )),
                _ => None,
            })
            .collect()
    }
}

impl GuestOsOps for MockGuestOsOps {
    fn ensure_dir(&self, path: &Path, mode: u32) -> Result<(), InitError> {
        let create_real = {
            let mut st = self.state.lock().expect("mock lock");
            st.existing_paths.insert(path.to_path_buf());
            st.ops.push(OsOpRecord::EnsureDir {
                path: path.to_path_buf(),
                mode,
            });
            st.create_real_dirs
        };
        if create_real {
            std::fs::create_dir_all(path).map_err(|source| InitError::CreateDir {
                path: path.to_path_buf(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(
                    |err| InitError::Chmod {
                        path: path.to_path_buf(),
                        mode,
                        reason: err.to_string(),
                    },
                )?;
            }
        }
        Ok(())
    }

    fn mount(&self, spec: &MountSpec) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        if st.fail_mount_targets.contains(&spec.target) {
            return Err(InitError::Mount {
                source_dev: spec.source.clone(),
                target: spec.target.clone(),
                fstype: spec.fstype.clone(),
                reason: "injected mount failure".to_string(),
            });
        }
        if let Some(ft) = &spec.fstype
            && st
                .fail_mount_fstypes
                .contains(&(spec.target.clone(), ft.clone()))
        {
            return Err(InitError::Mount {
                source_dev: spec.source.clone(),
                target: spec.target.clone(),
                fstype: spec.fstype.clone(),
                reason: format!("injected invalid fstype {ft}"),
            });
        }
        if st.fail_mount_once_targets.remove(&spec.target) {
            return Err(InitError::Mount {
                source_dev: spec.source.clone(),
                target: spec.target.clone(),
                fstype: spec.fstype.clone(),
                reason: "injected one-shot mount failure (unformatted volume)".to_string(),
            });
        }
        st.ops.push(OsOpRecord::Mount(spec.clone()));
        Ok(())
    }

    fn umount(&self, target: &Path, detach: bool, force: bool) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        if st.fail_umount_targets.contains(target) {
            return Err(InitError::Umount {
                target: target.to_path_buf(),
                reason: "injected umount failure".to_string(),
            });
        }
        st.ops.push(OsOpRecord::Umount {
            target: target.to_path_buf(),
            detach,
            force,
        });
        Ok(())
    }

    fn umount_in_namespace(
        &self,
        target: &Path,
        detach: bool,
        force: bool,
        namespace_pid: Option<u32>,
        namespace_path: Option<&Path>,
    ) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        if st.fail_umount_targets.contains(target) {
            return Err(InitError::Umount {
                target: target.to_path_buf(),
                reason: "injected umount failure".to_string(),
            });
        }
        if namespace_pid.is_none() && namespace_path.is_none() {
            st.ops.push(OsOpRecord::Umount {
                target: target.to_path_buf(),
                detach,
                force,
            });
        } else {
            st.ops.push(OsOpRecord::UmountInNamespace {
                target: target.to_path_buf(),
                detach,
                force,
                namespace_pid,
                namespace_path: namespace_path.map(Path::to_path_buf),
            });
        }
        Ok(())
    }

    fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::Chown {
            path: path.to_path_buf(),
            uid,
            gid,
        });
        Ok(())
    }

    fn chmod(&self, path: &Path, mode: u32) -> Result<(), InitError> {
        let create_real = {
            let mut st = self.state.lock().expect("mock lock");
            st.ops.push(OsOpRecord::Chmod {
                path: path.to_path_buf(),
                mode,
            });
            st.create_real_dirs
        };
        #[cfg(unix)]
        if create_real && path.exists() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(
                |err| InitError::Chmod {
                    path: path.to_path_buf(),
                    mode,
                    reason: err.to_string(),
                },
            )?;
        }
        #[cfg(not(unix))]
        let _ = create_real;
        Ok(())
    }

    fn write_sysfs(&self, path: &Path, value: &str) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.sysfs_values
            .insert(path.to_path_buf(), value.to_string());
        st.ops.push(OsOpRecord::WriteSysfs {
            path: path.to_path_buf(),
            value: value.to_string(),
        });
        Ok(())
    }

    fn mkswap_and_swapon(&self, device: &Path) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::MkswapSwapon {
            device: device.to_path_buf(),
        });
        Ok(())
    }

    fn is_blank_block_device(&self, device: &Path) -> Result<bool, InitError> {
        let st = self.state.lock().expect("mock lock");
        Ok(st.blank_devices.contains(device))
    }

    fn format_ext4(&self, device: &Path) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::FormatExt4 {
            device: device.to_path_buf(),
        });
        Ok(())
    }

    fn set_hostname(&self, hostname: &str) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::SetHostname {
            hostname: hostname.to_string(),
        });
        Ok(())
    }

    fn write_runtime_file(&self, path: &Path, content: &[u8], mode: u32) -> Result<(), InitError> {
        let create_real = {
            let mut st = self.state.lock().expect("mock lock");
            st.existing_paths.insert(path.to_path_buf());
            st.ops.push(OsOpRecord::WriteRuntimeFile {
                path: path.to_path_buf(),
                content: content.to_vec(),
                mode,
            });
            st.create_real_dirs
        };
        if create_real {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(path, content).map_err(|source| InitError::WriteFile {
                path: path.to_path_buf(),
                source,
            })?;
            self.chmod(path, mode)?;
        }
        Ok(())
    }

    fn unshare_mnt_net(&self) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::UnshareMntNet);
        Ok(())
    }

    fn configure_tun_interface(
        &self,
        ifname: &str,
        ipv4_cidr: &str,
        mtu: u32,
    ) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        if let Some(reason) = &st.fail_tun_reason {
            return Err(InitError::Tun {
                ifname: ifname.to_string(),
                reason: reason.clone(),
            });
        }
        st.ops.push(OsOpRecord::ConfigureTun {
            ifname: ifname.to_string(),
            ipv4_cidr: ipv4_cidr.to_string(),
            mtu,
        });
        Ok(())
    }

    fn fstrim(&self, mount_point: &Path) -> Result<u64, InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::Fstrim {
            mount_point: mount_point.to_path_buf(),
        });
        Ok(st.fstrim_bytes)
    }

    fn sync_fs(&self) {
        self.state
            .lock()
            .expect("mock lock")
            .ops
            .push(OsOpRecord::SyncFs);
    }

    fn send_signal(&self, pid: u32, signal: i32) -> Result<(), InitError> {
        let mut st = self.state.lock().expect("mock lock");
        st.ops.push(OsOpRecord::SendSignal { pid, signal });
        Ok(())
    }

    fn path_exists(&self, path: &Path) -> bool {
        let st = self.state.lock().expect("mock lock");
        if st.strict_virtual_paths {
            st.existing_paths.contains(path)
        } else {
            st.existing_paths.contains(path) || path.exists()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_neutral_paths_contain_zero_forbidden_brand_strings() {
        for p in GUEST_NEUTRAL_PATHS {
            assert!(
                !contains_forbidden_guest_brand(p),
                "guest path leaked brand identifier: {p}"
            );
        }
        assert!(!contains_forbidden_guest_brand(GUEST_HOSTNAME));
        assert!(!contains_forbidden_guest_brand(GUEST_RESOLV_CONF_CONTENT));
        assert!(contains_forbidden_guest_brand("/run/berth/quota.json"));
        assert!(contains_forbidden_guest_brand("BERTH_SESSION_TOKEN"));
        assert!(!contains_forbidden_guest_brand("/run/sys-state/quota.json"));
    }

    #[test]
    fn bootstrap_real_root_autodetects_hcs_scsi_erofs_formats_blank_ext4_home_and_writes_resolv() {
        let ops = MockGuestOsOps::new().with_strict_virtual_paths();
        // Hyper-V HCS SCSI disks appear as /dev/sdb (Layer 2 EROFS) and /dev/sdc (blank home).
        ops.add_existing_path("/dev/sdb");
        ops.add_existing_path("/dev/sdc");
        ops.add_blank_device("/dev/sdc");
        ops.fail_mount_once_at("/home/dev");

        let cfg = BootConfig {
            root_prefix: PathBuf::from("/"),
            device_poll_timeout: Duration::from_millis(50),
            ..BootConfig::default()
        };
        let report = bootstrap_guest(&ops, &cfg).expect("HCS bootstrap succeeds");
        assert_eq!(report.tools_dir, PathBuf::from("/opt/tools"));
        assert_eq!(report.home_dir, PathBuf::from("/home/dev"));

        let records = ops.records();
        assert!(records.contains(&OsOpRecord::SetHostname {
            hostname: "devbox".to_string(),
        }));
        assert!(records.contains(&OsOpRecord::WriteRuntimeFile {
            path: PathBuf::from("/run/resolv.conf"),
            content: b"nameserver 10.200.0.1\n".to_vec(),
            mode: 0o644,
        }));

        // Layer 2 /opt/tools mounted /dev/sdb as read-only ext4 (with automatic erofs fallback).
        let tools_mount = records
            .iter()
            .find_map(|r| match r {
                OsOpRecord::Mount(spec) if spec.target == Path::new("/opt/tools") => Some(spec),
                _ => None,
            })
            .expect("tools mount");
        assert_eq!(tools_mount.source, "/dev/sdb");
        assert_eq!(tools_mount.fstype.as_deref(), Some("ext4"));
        assert!(tools_mount.flags.contains(MountFlags::RDONLY));

        // Verify legacy EROFS Layer 2 still mounts cleanly via automatic fallback when ext4 fails.
        let erofs_ops = MockGuestOsOps::new().with_strict_virtual_paths();
        erofs_ops.add_existing_path("/dev/sdb");
        erofs_ops.add_existing_path("/dev/sdc");
        erofs_ops.fail_mount_once_at("/opt/tools");
        bootstrap_guest(&erofs_ops, &cfg).expect("legacy EROFS Layer 2 fallback succeeds");
        let erofs_records = erofs_ops.records();
        let erofs_tools_mount = erofs_records
            .iter()
            .rev()
            .find_map(|r| match r {
                OsOpRecord::Mount(spec) if spec.target == Path::new("/opt/tools") => Some(spec),
                _ => None,
            })
            .expect("fallback erofs tools mount");
        assert_eq!(erofs_tools_mount.source, "/dev/sdb");
        assert_eq!(erofs_tools_mount.fstype.as_deref(), Some("erofs"));

        // Layer 3 /home/dev formatted blank /dev/sdc via mkfs.ext4 and then mounted RW ext4.
        let fmt_pos = records
            .iter()
            .position(|r| {
                *r == OsOpRecord::FormatExt4 {
                    device: PathBuf::from("/dev/sdc"),
                }
            })
            .expect("format_ext4 invoked on blank /dev/sdc");
        let home_mount_pos = records
            .iter()
            .position(|r| {
                matches!(
                    r,
                    OsOpRecord::Mount(spec)
                        if spec.target == Path::new("/home/dev")
                            && spec.source == "/dev/sdc"
                            && spec.fstype.as_deref() == Some("ext4")
                            && !spec.flags.contains(MountFlags::RDONLY)
                )
            })
            .expect("home mount succeeded after format");
        assert!(
            fmt_pos < home_mount_pos,
            "mkfs.ext4 must run before retrying /home/dev mount"
        );
        assert!(records.contains(&OsOpRecord::Chown {
            path: PathBuf::from("/home/dev"),
            uid: 1000,
            gid: 1000,
        }));
        assert!(records.contains(&OsOpRecord::Chmod {
            path: PathBuf::from("/home/dev"),
            mode: 0o750,
        }));
    }

    #[test]
    fn bootstrap_real_root_refuses_to_format_non_blank_home_device() {
        let ops = MockGuestOsOps::new().with_strict_virtual_paths();
        ops.add_existing_path("/dev/sdb");
        ops.add_existing_path("/dev/sdc");
        // /dev/sdc is NOT marked blank — simulate a transient/recoverable mount failure.
        ops.fail_mount_at("/home/dev");

        let cfg = BootConfig {
            root_prefix: PathBuf::from("/"),
            device_poll_timeout: Duration::from_millis(50),
            ..BootConfig::default()
        };
        let err = bootstrap_guest(&ops, &cfg).expect_err("must fail closed without formatting");
        assert!(
            matches!(err, InitError::FormatFs { ref reason, .. } if reason.contains("non-blank")),
            "expected non-blank refusal error, got: {err}"
        );
        let records = ops.records();
        assert!(
            !records
                .iter()
                .any(|r| matches!(r, OsOpRecord::FormatExt4 { .. })),
            "mkfs.ext4 must NEVER be invoked on a non-blank home disk"
        );
    }

    #[test]
    fn bootstrap_real_root_falls_back_from_ext4_to_erofs_on_virtio_tools_device() {
        let ops = MockGuestOsOps::new().with_strict_virtual_paths();
        ops.add_existing_path("/dev/vdb");
        ops.add_existing_path("/dev/vdc");
        ops.fail_mount_fstype("/opt/tools", "ext4");

        let cfg = BootConfig {
            root_prefix: PathBuf::from("/"),
            device_poll_timeout: Duration::from_millis(50),
            ..BootConfig::default()
        };
        bootstrap_guest(&ops, &cfg).expect("virtio erofs fallback succeeds");

        let records = ops.records();
        let tools_mount = records
            .iter()
            .find_map(|r| match r {
                OsOpRecord::Mount(spec) if spec.target == Path::new("/opt/tools") => Some(spec),
                _ => None,
            })
            .expect("tools mount");
        assert_eq!(tools_mount.source, "/dev/vdb");
        assert_eq!(tools_mount.fstype.as_deref(), Some("erofs"));
        assert!(tools_mount.flags.contains(MountFlags::RDONLY));
    }

    #[test]
    fn bootstrap_mounts_expected_layers_zram_and_root_owned_sys_state() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ops = MockGuestOsOps::new().with_real_dirs();
        let zram_sys = tmp.path().join("sys/block/zram0");
        ops.add_existing_path(&zram_sys);

        let cfg = BootConfig {
            root_prefix: tmp.path().to_path_buf(),
            ..BootConfig::default()
        };
        let report = bootstrap_guest(&ops, &cfg).expect("bootstrap");

        assert!(report.zram_activated);
        assert_eq!(report.sys_state_dir, tmp.path().join("run/sys-state"));
        assert_eq!(report.tools_dir, tmp.path().join("opt/tools"));
        assert_eq!(report.home_dir, tmp.path().join("home/dev"));

        let records = ops.records();

        // Layer 2 /opt/tools MUST be mounted read-only.
        let tools_mount = records
            .iter()
            .find_map(|r| match r {
                OsOpRecord::Mount(spec) if spec.target == report.tools_dir => Some(spec),
                _ => None,
            })
            .expect("tools mount");
        assert!(tools_mount.flags.contains(MountFlags::RDONLY));

        // Layer 3 /home/dev MUST be mounted read-write (no RDONLY).
        let home_mount = records
            .iter()
            .find_map(|r| match r {
                OsOpRecord::Mount(spec) if spec.target == report.home_dir => Some(spec),
                _ => None,
            })
            .expect("home mount");
        assert!(!home_mount.flags.contains(MountFlags::RDONLY));

        // Root propagation MUST be set to MS_REC | MS_PRIVATE.
        let private_root = records.iter().any(|r| {
            matches!(
                r,
                OsOpRecord::Mount(spec)
                    if spec.target == tmp.path()
                        && spec.flags.contains(MountFlags::REC | MountFlags::PRIVATE)
            )
        });
        assert!(private_root, "root mount propagation must be private");

        // /run/sys-state MUST be owned by root:root (0:0) with mode 0755.
        assert!(records.contains(&OsOpRecord::Chown {
            path: report.sys_state_dir.clone(),
            uid: 0,
            gid: 0,
        }));
        assert!(records.contains(&OsOpRecord::Chmod {
            path: report.sys_state_dir.clone(),
            mode: 0o755,
        }));

        // zram disksize and mkswap/swapon must be invoked.
        assert_eq!(
            ops.sysfs_value(&zram_sys.join("disksize")).as_deref(),
            Some("536870912")
        );
        assert!(records.contains(&OsOpRecord::MkswapSwapon {
            device: tmp.path().join("dev/zram0"),
        }));

        // Verify real directory permissions on disk.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&report.sys_state_dir)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn bootstrap_skips_zram_cleanly_when_sysfs_absent() {
        let ops = MockGuestOsOps::new();
        let cfg = BootConfig {
            root_prefix: PathBuf::from("/mock-root"),
            ..BootConfig::default()
        };
        let report = bootstrap_guest(&ops, &cfg).expect("bootstrap without zram");
        assert!(!report.zram_activated);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn coordinated_reap_zombies_delivers_managed_exit_status_and_reaps_orphans() {
        let registry = global_pid_registry();
        let orphans_before = registry.total_orphaned_reaped();

        // Spawn a managed child exiting with code 42 and register it before reap.
        let (managed_pid, mut managed_rx) = {
            let _guard = registry.lock_spawn();
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 42"])
                .spawn()
                .expect("spawn managed");
            let pid = child.id();
            let rx = registry.register_locked(pid);
            // Deliberately drop the Child handle without waiting (std::process::Child::drop
            // does NOT wait or kill) so the child becomes a zombie for reap_zombies.
            drop(child);
            (pid, rx)
        };

        // Spawn an unmanaged orphan child exiting with code 7.
        let orphan_pid = {
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 7"])
                .spawn()
                .expect("spawn orphan");
            let pid = child.id();
            drop(child);
            pid
        };

        // Wait until both children have exited and been reaped via `reap_zombies_with_registry`.
        let mut observed_managed = None;
        for _ in 0..100 {
            let _ = reap_zombies_with_registry(registry);
            if observed_managed.is_none()
                && let Ok(status) = managed_rx.try_recv()
            {
                observed_managed = Some(status);
            }
            let orphan_gone = !Path::new(&format!("/proc/{orphan_pid}")).exists();
            if observed_managed.is_some() && orphan_gone {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(
            observed_managed,
            Some(ReapedExitStatus {
                pid: managed_pid,
                exit_code: 42,
                signal: None,
            })
        );
        assert!(
            !Path::new(&format!("/proc/{orphan_pid}")).exists(),
            "orphan zombie process should be reaped"
        );
        assert!(
            registry.total_orphaned_reaped() > orphans_before,
            "expected orphan zombie count to increment"
        );
        assert_eq!(
            registry.take_reaped_status(managed_pid),
            Some(ReapedExitStatus {
                pid: managed_pid,
                exit_code: 42,
                signal: None,
            })
        );
        registry.unregister(managed_pid);
        assert!(!registry.is_managed(managed_pid));
    }

    #[test]
    fn sync_and_unmount_home_unmounts_cleanly_and_falls_back_to_ro_remount() {
        let ops = MockGuestOsOps::new().with_strict_virtual_paths();
        let home = Path::new("/home/dev");

        assert!(sync_and_unmount_home(&ops, home));
        assert!(ops.sync_fs_count() >= 1);
        assert_eq!(ops.umount_calls(), vec![(home.to_path_buf(), false, false)]);

        // When umount returns EBUSY, fallback remounts read-only and calls sync_fs again.
        let busy_ops = MockGuestOsOps::new().with_strict_virtual_paths();
        busy_ops.fail_umount_at(home);
        assert!(sync_and_unmount_home(&busy_ops, home));
        assert!(busy_ops.sync_fs_count() >= 2);
        let remounted_ro = busy_ops.records().iter().any(|r| {
            matches!(
                r,
                OsOpRecord::Mount(spec)
                    if spec.target == home
                        && spec.flags.contains(MountFlags::REMOUNT | MountFlags::RDONLY)
            )
        });
        assert!(
            remounted_ro,
            "EBUSY umount must fall back to MS_REMOUNT|MS_RDONLY"
        );
    }

    #[test]
    fn bootstrap_real_root_mounts_home_ext4_with_nodelalloc_commit_options() {
        let ops = MockGuestOsOps::new().with_strict_virtual_paths();
        ops.add_existing_path("/dev/sdb");
        ops.add_existing_path("/dev/sdc");

        let cfg = BootConfig {
            root_prefix: PathBuf::from("/"),
            device_poll_timeout: Duration::from_millis(50),
            ..BootConfig::default()
        };
        bootstrap_guest(&ops, &cfg).expect("bootstrap succeeds");

        let home_mount = ops
            .records()
            .into_iter()
            .find_map(|r| match r {
                OsOpRecord::Mount(spec) if spec.target == Path::new("/home/dev") => Some(spec),
                _ => None,
            })
            .expect("home mount recorded");
        assert_eq!(
            home_mount.options.as_deref(),
            Some("nodelalloc,commit=2"),
            "real ext4 /home/dev mount must pass nodelalloc,commit=2"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn readonly_or_kernel_vfs_distinguishes_sysfs_proc_from_writable_tmp() {
        assert!(
            linux_sys::is_readonly_or_kernel_vfs(Path::new("/proc")),
            "/proc must be recognized as a kernel virtual filesystem"
        );
        assert!(
            linux_sys::is_readonly_or_kernel_vfs(Path::new("/sys")),
            "/sys must be recognized as a kernel virtual filesystem"
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        assert!(
            !linux_sys::is_readonly_or_kernel_vfs(tmp.path()),
            "writable tempdir must NOT be treated as a read-only or kernel VFS"
        );
    }
}
