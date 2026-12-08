//! High-performance pure-Rust Linux/WSL2 FUSE VFS backed by [`crate::vfs_core::VfsCore`].
//!
//! Architecture & Linux 6.18 invariants (zero `unsafe` code):
//! 1. **Never enables `FUSE_WRITEBACK_CACHE`**: Host trees are shared live with host
//!    editors (e.g. VS Code / Windows tools); writeback caching causes dirty-page
//!    corruption, stale `O_APPEND` EOF, and `mmap` hazards, and is mutually exclusive
//!    with `FUSE_PASSTHROUGH` in Linux 6.18.
//! 2. **Tier-1 Kernel Passthrough (`FUSE_PASSTHROUGH`)**: When `prefer_passthrough` is
//!    enabled and the kernel advertises `FUSE_PASSTHROUGH`, requests `max_stack_depth = 2`
//!    and registers per-inode `BackingId`s under a bounded FD budget. If `open_backing`
//!    fails with `EPERM`/`ENOSYS` (unprivileged user without `init_user_ns` `CAP_SYS_ADMIN`),
//!    permanently latches `passthrough_supported = false` and transparently falls back to
//!    Tier-2 write-through with zero user-visible errors.
//! 3. **Tier-2 High-Perf Write-Through**: Negotiates `FUSE_ASYNC_READ`, `FUSE_BIG_WRITES`,
//!    `FUSE_DO_READDIRPLUS`, `FUSE_READDIRPLUS_AUTO`, `FUSE_PARALLEL_DIROPS`,
//!    `FUSE_CACHE_SYMLINKS`, `FUSE_AUTO_INVAL_DATA`, bounded 1s TTLs, lock-free
//!    `Arc<File>` I/O outside handle-table locks, `O_WRONLY` -> `O_RDWR` upgrade for
//!    partial-page reads, and strict separation of atomic `O_APPEND` writes from
//!    positional `FileExt::write_at`.
//! 4. **Same-UserNS Rootless Direct Mount (`berth __linux-vfs-init`)**: Opens `/dev/fuse`
//!    and calls `mount(2)` inside the helper's user+mount namespace (without `fusermount3`),
//!    passing `[fuse_fd, userns_fd]` back over `SCM_RIGHTS` for `fuser::Session::from_fd`.
//!    Automatically falls back to `fuser::spawn_mount` (`fusermount3`) if unprivileged
//!    `unshare(CLONE_NEWUSER)` is restricted (e.g. Ubuntu 24.04 AppArmor).

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::vfs_core::VfsCore;

/// Configuration for mounting a [`VfsCore`]-backed Linux FUSE filesystem.
#[derive(Clone)]
pub struct FuseMountConfig {
    pub vfs: Arc<VfsCore>,
    pub mountpoint: PathBuf,
    pub fs_name: String,
    pub prefer_passthrough: bool,
    pub worker_threads: usize,
}

impl fmt::Debug for FuseMountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FuseMountConfig")
            .field("mountpoint", &self.mountpoint)
            .field("fs_name", &self.fs_name)
            .field("prefer_passthrough", &self.prefer_passthrough)
            .field("worker_threads", &self.worker_threads)
            .finish()
    }
}

/// Owns a mounted Linux FUSE session and guarantees idempotent unmount on drop.
pub struct FuseMountHandle {
    mountpoint: PathBuf,
    #[cfg(target_os = "linux")]
    passthrough_active: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    destroyed: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    #[cfg(target_os = "linux")]
    backend: Option<linux::MountBackend>,
}

impl fmt::Debug for FuseMountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FuseMountHandle")
            .field("mountpoint", &self.mountpoint)
            .field("passthrough_active", &self.is_passthrough_active())
            .finish()
    }
}

impl FuseMountHandle {
    /// Mounts the VFS for use with Linux `bwrap`.
    ///
    /// First attempts the rootless same-userns direct mount via `bh_exe __linux-vfs-init`
    /// (zero `fusermount3` dependency). If that fails (e.g., AppArmor blocks unprivileged
    /// `CLONE_NEWUSER`), falls back cleanly to `fuser::spawn_mount` returning `(handle, None)`.
    #[cfg(target_os = "linux")]
    pub fn mount_for_bwrap(
        config: FuseMountConfig,
        bh_exe: &Path,
    ) -> io::Result<(Self, Option<rustix::fd::OwnedFd>)> {
        linux::mount_for_bwrap(config, bh_exe)
    }

    /// Non-Linux Unix stub (macOS / BSDs use loopback NFSv3 instead of Linux FUSE).
    #[cfg(all(unix, not(target_os = "linux")))]
    pub fn mount_for_bwrap(
        _config: FuseMountConfig,
        _bh_exe: &Path,
    ) -> io::Result<(Self, Option<rustix::fd::OwnedFd>)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux FUSE VFS mount is only supported on Linux",
        ))
    }

    /// Mounts the VFS directly in the current mount namespace (via `fuser::spawn_mount`).
    #[cfg(target_os = "linux")]
    pub fn mount_standalone(config: FuseMountConfig) -> io::Result<Self> {
        linux::mount_standalone(config)
    }

    /// Non-Linux stub.
    #[cfg(not(target_os = "linux"))]
    pub fn mount_standalone(_config: FuseMountConfig) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux FUSE VFS mount is only supported on Linux",
        ))
    }

    /// Returns the mountpoint path.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Returns `true` if Linux kernel `FUSE_PASSTHROUGH` (Tier 1) has actively attached
    /// at least one backing file on this mount.
    pub fn is_passthrough_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.passthrough_active
                .load(std::sync::atomic::Ordering::Acquire)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Unmounts the FUSE filesystem and waits boundedly for background session teardown.
    /// Idempotent — safe to call multiple times or rely on [`Drop`].
    pub fn unmount(&mut self) {
        #[cfg(target_os = "linux")]
        {
            if let Some(backend) = self.backend.take() {
                linux::teardown_backend(backend, &self.mountpoint, &self.destroyed);
            }
        }
    }
}

impl Drop for FuseMountHandle {
    fn drop(&mut self) {
        self.unmount();
    }
}

/// Entry point for the hidden CLI subcommand `berth __linux-vfs-init`.
///
/// Accepts:
/// `--sock <uds_path> --mountpoint <dir> --uid <target_uid> --gid <target_gid> --fs-name <name>`
#[cfg(target_os = "linux")]
pub fn run_linux_vfs_init_helper(args: &[String]) -> anyhow::Result<()> {
    linux::run_linux_vfs_init_helper(args)
}

/// Non-Linux stub for `berth __linux-vfs-init`.
#[cfg(not(target_os = "linux"))]
pub fn run_linux_vfs_init_helper(_args: &[String]) -> anyhow::Result<()> {
    anyhow::bail!("`berth __linux-vfs-init` is only supported on Linux")
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CString, OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, IoSlice, IoSliceMut, Read, Write};
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, Weak};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use anyhow::{Context, bail};
    use dashmap::DashMap;
    use fuser::{
        AccessFlags, BackgroundSession, BackingId, BsdFileFlags, Config, Errno, FileAttr,
        FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags, KernelConfig,
        LockOwner, MountOption, OpenAccMode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate,
        ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyLseek,
        ReplyOpen, ReplyStatfs, ReplyWrite, Request, Session, SessionACL, TimeOrNow, WriteFlags,
    };
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{
        Access, AtFlags, CWD, FallocateFlags, Gid, Mode, OFlags, RenameFlags as RustixRenameFlags,
        SeekFrom, Timestamps, UTIME_NOW, UTIME_OMIT, Uid,
    };
    use rustix::mount::{MountFlags, UnmountFlags};
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    };
    use rustix::thread::UnshareFlags;
    use tempfile::TempDir;

    use super::{FuseMountConfig, FuseMountHandle};
    use crate::vfs_core::{
        BackingDomain, NodeEntry, ROOT_NODE_ID, SYNTHETIC_NEVER_INDEX_NODE_ID, VfsCore,
    };

    /// Bounded entry/attribute cache TTL so live host edits become visible quickly.
    const TTL: Duration = Duration::from_secs(1);

    /// Upper bound on concurrent unique kernel `BackingId`s to stay well below `RLIMIT_NOFILE`.
    const MAX_BACKING_IDS: usize = 512;

    /// Upper bound on single read allocation size as defense-in-depth (16 MiB).
    const MAX_READ_SIZE: usize = 16 * 1024 * 1024;

    /// Maximum time to wait for `berth __linux-vfs-init` to connect and pass FDs.
    const HELPER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    /// Maximum time to wait for `Filesystem::destroy` after unmounting a direct-helper session.
    const DESTROY_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

    /// Maximum time to wait for the helper process to exit after sending the ack byte.
    const HELPER_EXIT_TIMEOUT: Duration = Duration::from_secs(2);

    /// Synthetic Spotlight suppression filename exposed at root when enabled.
    const METADATA_NEVER_INDEX_NAME: &str = ".metadata_never_index";

    /// Background process & IPC socket kept alive when the helper mounted inside a
    /// private user+mount namespace (`CLONE_NEWUSER | CLONE_NEWNS`).
    pub(super) struct HelperKeepalive {
        child: Child,
        ack_stream: Option<UnixStream>,
        _sock_dir: TempDir,
    }

    pub(super) enum MountBackend {
        Fuser(BackgroundSession),
        DirectHelper {
            bg: BackgroundSession,
            helper: Option<HelperKeepalive>,
            in_child_userns: bool,
        },
    }

    /// Parsed CLI arguments for `berth __linux-vfs-init`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct HelperArgs {
        sock: PathBuf,
        mountpoint: PathBuf,
        uid: u32,
        gid: u32,
        fs_name: String,
    }

    fn parse_helper_args(args: &[String]) -> anyhow::Result<HelperArgs> {
        let mut sock: Option<PathBuf> = None;
        let mut mountpoint: Option<PathBuf> = None;
        let mut uid: Option<u32> = None;
        let mut gid: Option<u32> = None;
        let mut fs_name: Option<String> = None;

        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg, None),
            };
            let next_val = |idx: &mut usize, name: &str| -> anyhow::Result<String> {
                if let Some(v) = inline_val {
                    Ok(v.to_string())
                } else {
                    *idx += 1;
                    args.get(*idx)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("missing value for {name}"))
                }
            };

            match flag {
                "--sock" => sock = Some(PathBuf::from(next_val(&mut i, "--sock")?)),
                "--mountpoint" => {
                    mountpoint = Some(PathBuf::from(next_val(&mut i, "--mountpoint")?));
                }
                "--uid" => {
                    let raw = next_val(&mut i, "--uid")?;
                    uid = Some(
                        raw.parse::<u32>()
                            .with_context(|| format!("invalid --uid value: {raw}"))?,
                    );
                }
                "--gid" => {
                    let raw = next_val(&mut i, "--gid")?;
                    gid = Some(
                        raw.parse::<u32>()
                            .with_context(|| format!("invalid --gid value: {raw}"))?,
                    );
                }
                "--fs-name" => fs_name = Some(next_val(&mut i, "--fs-name")?),
                other => bail!("unknown __linux-vfs-init argument: {other}"),
            }
            i += 1;
        }

        Ok(HelperArgs {
            sock: sock.ok_or_else(|| anyhow::anyhow!("missing required --sock"))?,
            mountpoint: mountpoint
                .ok_or_else(|| anyhow::anyhow!("missing required --mountpoint"))?,
            uid: uid.ok_or_else(|| anyhow::anyhow!("missing required --uid"))?,
            gid: gid.ok_or_else(|| anyhow::anyhow!("missing required --gid"))?,
            fs_name: fs_name.unwrap_or_else(|| "berth-vfs".to_string()),
        })
    }

    /// Runs the `berth __linux-vfs-init` helper inside a dedicated process.
    pub(super) fn run_linux_vfs_init_helper(args: &[String]) -> anyhow::Result<()> {
        let parsed = parse_helper_args(args)?;

        let outer_uid = rustix::process::geteuid().as_raw();
        let outer_gid = rustix::process::getegid().as_raw();
        let need_userns = outer_uid != 0 || parsed.uid != outer_uid || parsed.gid != outer_gid;

        if need_userns {
            // SAFETY-EQUIVALENT NOTE: `rustix::thread::unshare` is safe-typed in rustix 1.1
            // (only deprecated because of `CLONE_FILES` across multi-threaded processes).
            // This helper is single-threaded and only unshares `NEWUSER | NEWNS`.
            #[allow(deprecated)]
            rustix::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
                .context("unshare(CLONE_NEWUSER | CLONE_NEWNS) failed")?;

            // Linux requires writing "deny" to setgroups before writing gid_map in an
            // unprivileged user namespace (and it is harmless for a 1-ID map when root).
            match fs::write("/proc/self/setgroups", b"deny") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("write /proc/self/setgroups failed"),
            }

            let uid_map = format!("{} {} 1\n", parsed.uid, outer_uid);
            fs::write("/proc/self/uid_map", uid_map.as_bytes())
                .context("write /proc/self/uid_map failed")?;

            let gid_map = format!("{} {} 1\n", parsed.gid, outer_gid);
            fs::write("/proc/self/gid_map", gid_map.as_bytes())
                .context("write /proc/self/gid_map failed")?;
        }

        let mp_meta = fs::metadata(&parsed.mountpoint).with_context(|| {
            format!(
                "stat FUSE mountpoint {} failed",
                parsed.mountpoint.display()
            )
        })?;
        if !mp_meta.is_dir() {
            bail!(
                "FUSE mountpoint is not a directory: {}",
                parsed.mountpoint.display()
            );
        }
        let rootmode = (mp_meta.mode() & 0o7777) | libc::S_IFDIR;

        // CRITICAL Linux 6.18 invariant (`fs/fuse/inode.c`): `/dev/fuse` MUST be opened
        // inside the exact user namespace that will own the FUSE superblock.
        let fuse_fd = rustix::fs::open("/dev/fuse", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
            .context("open /dev/fuse failed")?;

        let mut opts = format!(
            "fd={},rootmode={:o},user_id={},group_id={}",
            fuse_fd.as_fd().as_raw_fd(),
            rootmode,
            parsed.uid,
            parsed.gid
        );
        if !need_userns {
            // Root in init_user_ns may pass allow_other so child user namespaces (e.g.
            // bwrap --unshare-user --uid 1000) can seamlessly traverse the FUSE mount.
            opts.push_str(",allow_other");
        }
        let c_opts = CString::new(opts).context("invalid NUL byte in mount options")?;

        let source = sanitize_mount_source(&parsed.fs_name);
        rustix::mount::mount(
            source.as_str(),
            &parsed.mountpoint,
            "fuse.berth",
            MountFlags::NOSUID | MountFlags::NODEV,
            Some(c_opts.as_c_str()),
        )
        .with_context(|| {
            format!(
                "direct mount(fuse.berth) at {} failed",
                parsed.mountpoint.display()
            )
        })?;

        let userns_fd = rustix::fs::open(
            "/proc/self/ns/user",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("open /proc/self/ns/user failed")?;

        let mut stream = UnixStream::connect(&parsed.sock).with_context(|| {
            format!(
                "connect to parent UDS {} failed",
                parsed.sock.display()
            )
        })?;

        send_fds(&stream, &[fuse_fd.as_fd(), userns_fd.as_fd()])
            .context("send [fuse_fd, userns_fd] via SCM_RIGHTS failed")?;

        // Drop our copies of the FDs immediately so the kernel sees only the parent's
        // references to `/dev/fuse` and `/proc/self/ns/user`.
        drop(fuse_fd);
        drop(userns_fd);

        // Wait for the parent ack byte (or EOF) before exiting. When `need_userns` is
        // true, staying alive here keeps our private mount namespace & FUSE superblock
        // alive until `FuseMountHandle::unmount()` releases us.
        let mut ack = [0u8; 1];
        let _ = stream.read(&mut ack);

        if need_userns {
            let _ = rustix::mount::unmount(&parsed.mountpoint, UnmountFlags::DETACH);
        }

        Ok(())
    }

    fn sanitize_mount_source(fs_name: &str) -> String {
        let cleaned: String = fs_name
            .chars()
            .filter(|&c| c != '\0' && c != ',' && c != '\\')
            .collect();
        if cleaned.is_empty() {
            "berth-vfs".to_string()
        } else {
            cleaned
        }
    }

    fn send_fds(stream: &UnixStream, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        let payload = [1u8];
        let iov = [IoSlice::new(&payload)];
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut cmsg_space);
        if !control.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(io::Error::other("SCM_RIGHTS control buffer too small"));
        }
        loop {
            match sendmsg(stream, &iov, &mut control, SendFlags::NOSIGNAL) {
                Ok(n) if n > 0 => return Ok(()),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sendmsg wrote 0 bytes",
                    ));
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn recv_two_fds(stream: &UnixStream) -> io::Result<(OwnedFd, OwnedFd)> {
        stream.set_read_timeout(Some(HELPER_CONNECT_TIMEOUT))?;
        let mut payload = [0u8; 16];
        let mut iov = [IoSliceMut::new(&mut payload)];
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = RecvAncillaryBuffer::new(&mut cmsg_space);

        let msg = loop {
            match recvmsg(stream, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC) {
                Ok(m) => break m,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        };

        if msg.bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before receiving FUSE/userns FDs from helper",
            ));
        }

        let mut received = Vec::with_capacity(2);
        for cmsg in control.drain() {
            if let RecvAncillaryMessage::ScmRights(iter) = cmsg {
                received.extend(iter);
            }
        }

        if received.len() < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected 2 FDs from helper, got {}", received.len()),
            ));
        }

        let mut iter = received.into_iter();
        let fuse_fd = iter.next().unwrap();
        let userns_fd = iter.next().unwrap();
        Ok((fuse_fd, userns_fd))
    }

    fn is_distinct_userns(userns_fd: &OwnedFd) -> bool {
        let Ok(self_stat) = rustix::fs::stat("/proc/self/ns/user") else {
            return false;
        };
        let Ok(other_stat) = rustix::fs::fstat(userns_fd) else {
            return false;
        };
        self_stat.st_dev != other_stat.st_dev || self_stat.st_ino != other_stat.st_ino
    }

    fn accept_with_child_watch(
        listener: &UnixListener,
        child: &mut Child,
        timeout: Duration,
    ) -> io::Result<UnixStream> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + timeout;

        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }

            if let Some(status) = child.try_wait()? {
                let mut stderr_msg = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut stderr_msg);
                }
                return Err(io::Error::other(format!(
                    "__linux-vfs-init exited early ({status}): {}",
                    stderr_msg.trim()
                )));
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for __linux-vfs-init helper connection",
                ));
            }

            let step = (deadline - now).min(Duration::from_millis(50));
            let ts = Timespec {
                tv_sec: step.as_secs() as i64,
                tv_nsec: step.subsec_nanos() as i64,
            };
            let mut pfds = [PollFd::new(listener, PollFlags::IN)];
            match poll(&mut pfds, Some(&ts)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub(super) fn mount_for_bwrap(
        config: FuseMountConfig,
        bh_exe: &Path,
    ) -> io::Result<(FuseMountHandle, Option<OwnedFd>)> {
        let _ = crate::vfs_core::raise_nofile_soft_limit(16_384);
        fs::create_dir_all(&config.mountpoint)?;

        match mount_via_direct_helper(&config, bh_exe) {
            Ok(res) => Ok(res),
            Err(err) => {
                tracing::debug!(
                    mountpoint = %config.mountpoint.display(),
                    error = %err,
                    "direct same-userns FUSE helper failed; falling back to fuser::spawn_mount"
                );
                let handle = mount_standalone(config)?;
                Ok((handle, None))
            }
        }
    }

    fn mount_via_direct_helper(
        config: &FuseMountConfig,
        bh_exe: &Path,
    ) -> io::Result<(FuseMountHandle, Option<OwnedFd>)> {
        let sock_dir = tempfile::Builder::new()
            .prefix("berth-fuse-init-")
            .tempdir()?;
        let sock_path = sock_dir.path().join("init.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let fs_name = sanitize_mount_source(&config.fs_name);

        let mut child = Command::new(bh_exe)
            .arg("__linux-vfs-init")
            .arg("--sock")
            .arg(&sock_path)
            .arg("--mountpoint")
            .arg(&config.mountpoint)
            .arg("--uid")
            .arg(uid.to_string())
            .arg("--gid")
            .arg(gid.to_string())
            .arg("--fs-name")
            .arg(&fs_name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut stream = match accept_with_child_watch(&listener, &mut child, HELPER_CONNECT_TIMEOUT)
        {
            Ok(s) => s,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        let (fuse_fd, userns_fd) = match recv_two_fds(&stream) {
            Ok(fds) => fds,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        let in_child_userns = is_distinct_userns(&userns_fd);
        let workers = config.worker_threads.max(1);

        let passthrough_active = Arc::new(AtomicBool::new(false));
        let destroyed = Arc::new((Mutex::new(false), Condvar::new()));
        let fs_impl = BerthFuseFs::new(
            Arc::clone(&config.vfs),
            config.prefer_passthrough,
            Arc::clone(&passthrough_active),
            Arc::clone(&destroyed),
        );

        // NOTE: In Linux `fs/fuse/dev.c`, `FUSE_DEV_IOC_CLONE` requires the new `/dev/fuse`
        // opener's `user_ns` to equal the original `/dev/fuse` opener's `user_ns`. Therefore
        // `clone_fd` can only be enabled when the parent shares the helper's userns; across
        // user namespaces `n_threads` still runs concurrently over the shared `Arc<DevFuse>`.
        let mut fuser_cfg = Config::default();
        fuser_cfg.acl = SessionACL::All;
        fuser_cfg.n_threads = Some(workers);
        fuser_cfg.clone_fd = !in_child_userns && workers > 1;

        let session = match Session::from_fd(fs_impl, fuse_fd, SessionACL::All, fuser_cfg) {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.write_all(b"E");
                drop(stream);
                let _ = child.kill();
                let _ = child.wait();
                if !in_child_userns {
                    let _ = rustix::mount::unmount(&config.mountpoint, UnmountFlags::DETACH);
                }
                return Err(e);
            }
        };

        let bg = match session.spawn() {
            Ok(b) => b,
            Err(e) => {
                let _ = stream.write_all(b"E");
                drop(stream);
                let _ = child.kill();
                let _ = child.wait();
                if !in_child_userns {
                    let _ = rustix::mount::unmount(&config.mountpoint, UnmountFlags::DETACH);
                }
                return Err(e);
            }
        };

        if in_child_userns {
            let handle = FuseMountHandle {
                mountpoint: config.mountpoint.clone(),
                passthrough_active,
                destroyed,
                backend: Some(MountBackend::DirectHelper {
                    bg,
                    helper: Some(HelperKeepalive {
                        child,
                        ack_stream: Some(stream),
                        _sock_dir: sock_dir,
                    }),
                    in_child_userns: true,
                }),
            };
            Ok((handle, Some(userns_fd)))
        } else {
            // Host-mount-namespace mount outlives the helper; ack and reap helper now.
            let _ = stream.write_all(b"K");
            drop(stream);
            wait_child_bounded(&mut child, HELPER_EXIT_TIMEOUT);
            drop(sock_dir);

            let handle = FuseMountHandle {
                mountpoint: config.mountpoint.clone(),
                passthrough_active,
                destroyed,
                backend: Some(MountBackend::DirectHelper {
                    bg,
                    helper: None,
                    in_child_userns: false,
                }),
            };
            // Do not pass our own current userns to `bwrap --userns` (Linux `setns`
            // rejects re-entering the caller's own user namespace with `EINVAL`).
            drop(userns_fd);
            Ok((handle, None))
        }
    }

    pub(super) fn mount_standalone(config: FuseMountConfig) -> io::Result<FuseMountHandle> {
        let _ = crate::vfs_core::raise_nofile_soft_limit(16_384);
        fs::create_dir_all(&config.mountpoint)?;

        let workers = config.worker_threads.max(1);
        let passthrough_active = Arc::new(AtomicBool::new(false));
        let destroyed = Arc::new((Mutex::new(false), Condvar::new()));
        let fs_impl = BerthFuseFs::new(
            Arc::clone(&config.vfs),
            config.prefer_passthrough,
            Arc::clone(&passthrough_active),
            Arc::clone(&destroyed),
        );

        let is_root = rustix::process::geteuid().is_root();
        let mut fuser_cfg = Config::default();
        fuser_cfg.mount_options = vec![
            MountOption::FSName(sanitize_mount_source(&config.fs_name)),
            MountOption::Subtype("berth".to_string()),
            MountOption::NoDev,
            MountOption::NoSuid,
        ];
        // Root can mount with `allow_other` directly without `/etc/fuse.conf`; non-root
        // defaults to `Owner` so `fusermount3` works even without `user_allow_other`.
        fuser_cfg.acl = if is_root {
            SessionACL::All
        } else {
            SessionACL::Owner
        };
        fuser_cfg.n_threads = Some(workers);
        fuser_cfg.clone_fd = workers > 1;

        let bg = fuser::spawn_mount(fs_impl, &config.mountpoint, &fuser_cfg)?;
        Ok(FuseMountHandle {
            mountpoint: config.mountpoint,
            passthrough_active,
            destroyed,
            backend: Some(MountBackend::Fuser(bg)),
        })
    }

    pub(super) fn teardown_backend(
        backend: MountBackend,
        mountpoint: &Path,
        destroyed: &Arc<(Mutex<bool>, Condvar)>,
    ) {
        match backend {
            MountBackend::Fuser(bg) => {
                if let Err(err) = bg.umount_and_join() {
                    tracing::debug!(
                        mountpoint = %mountpoint.display(),
                        error = %err,
                        "fuser umount_and_join returned error during teardown"
                    );
                }
                // Always ensure lazy host detach (`fusermount3 -u -z` for non-root or
                // `MNT_DETACH` for root) so no FUSE mount can linger in `/proc/mounts` if
                // `fuser`'s synchronous unmount hit transient EBUSY.
                unmount_host_mountpoint(mountpoint);
            }
            MountBackend::DirectHelper {
                bg,
                helper,
                in_child_userns,
            } => {
                if let Some(mut h) = helper {
                    if let Some(mut s) = h.ack_stream.take() {
                        let _ = s.write_all(b"K");
                    }
                    wait_child_bounded(&mut h.child, HELPER_EXIT_TIMEOUT);
                }
                if !in_child_userns {
                    unmount_host_mountpoint(mountpoint);
                }
                // Wait boundedly for `Filesystem::destroy` before deciding whether to join
                // or detach `BackgroundSession` (prevents hanging if a rogue process still
                // holds an open CWD inside a lazily detached mount).
                let (lock, cvar) = &**destroyed;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let deadline = Instant::now() + DESTROY_WAIT_TIMEOUT;
                while !*guard {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let (g, res) = cvar
                        .wait_timeout(guard, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = g;
                    if res.timed_out() {
                        break;
                    }
                }
                let finished = *guard;
                drop(guard);

                if finished {
                    let _ = bg.join();
                } else {
                    drop(bg);
                }
            }
        }
    }

    fn wait_child_bounded(child: &mut Child, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return,
            }
        }
    }

    fn unmount_host_mountpoint(mountpoint: &Path) {
        match rustix::mount::unmount(mountpoint, UnmountFlags::DETACH) {
            Ok(()) => return,
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => return,
            Err(_) => {}
        }
        for bin in ["fusermount3", "fusermount"] {
            if let Ok(status) = Command::new(bin)
                .args(["-u", "-z"])
                .arg(mountpoint)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                if status.success() {
                    return;
                }
            }
        }
    }

    /// Computes the desired Tier-2 + optional Tier-1 `InitFlags` subset for the given kernel
    /// capability mask. Guarantees `FUSE_WRITEBACK_CACHE` is NEVER requested.
    fn desired_init_capabilities(avail: InitFlags, prefer_passthrough: bool) -> InitFlags {
        let tier2 = InitFlags::FUSE_ASYNC_READ
            | InitFlags::FUSE_BIG_WRITES
            | InitFlags::FUSE_DO_READDIRPLUS
            | InitFlags::FUSE_READDIRPLUS_AUTO
            | InitFlags::FUSE_PARALLEL_DIROPS
            | InitFlags::FUSE_CACHE_SYMLINKS
            | InitFlags::FUSE_AUTO_INVAL_DATA
            | InitFlags::FUSE_MAX_PAGES
            | InitFlags::FUSE_ABORT_ERROR;

        let mut wanted = tier2 & avail;
        if prefer_passthrough && avail.contains(InitFlags::FUSE_PASSTHROUGH) {
            wanted |= InitFlags::FUSE_PASSTHROUGH;
        }
        // Hard Linux 6.18 invariant: never enable writeback cache on live shared host trees.
        wanted.remove(InitFlags::FUSE_WRITEBACK_CACHE);
        wanted
    }

    /// Returns `true` when an `open_backing` error indicates kernel-wide lack of passthrough
    /// privilege or support (requiring permanent fallback to Tier 2).
    fn is_permanent_passthrough_denial(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::ENOSYS))
    }

    /// RAII wrapper around a `fuser::BackingId` that decrements the active backing count
    /// automatically when the last open handle referencing this inode is released.
    struct BackingLease {
        id: BackingId,
        active_count: Arc<AtomicUsize>,
    }

    impl Drop for BackingLease {
        fn drop(&mut self) {
            self.active_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[derive(Default)]
    struct InodeIoEntry {
        backing: Option<Weak<BackingLease>>,
        non_passthrough_opens: usize,
    }

    /// Tracks per-inode passthrough vs non-passthrough state so an inode never mixes
    /// passthrough and non-passthrough handles concurrently (Linux 6.18 kernel invariant),
    /// and enforces a strict global `MAX_BACKING_IDS` budget.
    struct InodeIoTable {
        entries: Mutex<HashMap<u64, InodeIoEntry>>,
        active_backings: Arc<AtomicUsize>,
        max_backings: usize,
    }

    impl InodeIoTable {
        fn new(max_backings: usize) -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
                active_backings: Arc::new(AtomicUsize::new(0)),
                max_backings,
            }
        }

        #[cfg(test)]
        fn active_backing_count(&self) -> usize {
            self.active_backings.load(Ordering::Acquire)
        }

        /// Fast-path lookup: returns `Ok(Some(lease))` if this inode already has a live
        /// `BackingId`, `Ok(None)` if eligible to attempt creating one, or `Err(())` if
        /// passthrough cannot be used right now (active non-passthrough open or budget full).
        fn precheck_passthrough(&self, node_id: u64) -> Result<Option<Arc<BackingLease>>, ()> {
            let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(&node_id) {
                if entry.non_passthrough_opens > 0 {
                    return Err(());
                }
                if let Some(existing) = entry.backing.as_ref().and_then(Weak::upgrade) {
                    return Ok(Some(existing));
                }
            }
            if self.active_backings.load(Ordering::Acquire) >= self.max_backings {
                return Err(());
            }
            Ok(None)
        }

        /// Atomically installs a newly opened `BackingId` for `node_id`, resolving races
        /// with concurrent opens on the same inode cleanly.
        ///
        /// Returns `Some(Arc<BackingLease>)` if passthrough won (either our ID or a
        /// racing winner's ID), or `None` if a concurrent non-passthrough open beat us
        /// (in which case our `BackingId` is dropped and `non_passthrough_opens` is
        /// incremented so the caller replies with Tier 2).
        fn commit_passthrough_or_tier2(
            &self,
            node_id: u64,
            new_id: BackingId,
        ) -> Option<Arc<BackingLease>> {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(node_id).or_default();
            if entry.non_passthrough_opens > 0 {
                drop(new_id);
                entry.non_passthrough_opens += 1;
                return None;
            }
            if let Some(existing) = entry.backing.as_ref().and_then(Weak::upgrade) {
                drop(new_id);
                return Some(existing);
            }
            if self.active_backings.load(Ordering::Acquire) >= self.max_backings {
                drop(new_id);
                entry.non_passthrough_opens += 1;
                return None;
            }
            self.active_backings.fetch_add(1, Ordering::AcqRel);
            let lease = Arc::new(BackingLease {
                id: new_id,
                active_count: Arc::clone(&self.active_backings),
            });
            entry.backing = Some(Arc::downgrade(&lease));
            Some(lease)
        }

        /// Registers a Tier-2 non-passthrough open unless a racing thread just put the
        /// inode into passthrough mode (in which case returns that live `BackingLease`
        /// so we still obey the kernel's no-mixed-mode invariant).
        fn register_non_passthrough(&self, node_id: u64) -> Option<Arc<BackingLease>> {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(node_id).or_default();
            if let Some(existing) = entry.backing.as_ref().and_then(Weak::upgrade) {
                return Some(existing);
            }
            entry.backing = None;
            entry.non_passthrough_opens += 1;
            None
        }

        /// Releases either a passthrough handle (after dropping its `BackingLease`) or a
        /// Tier-2 non-passthrough open handle.
        fn release_handle(&self, node_id: u64, was_passthrough: bool) {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let remove = if let Some(entry) = map.get_mut(&node_id) {
                if was_passthrough {
                    let still_alive = entry
                        .backing
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .is_some();
                    if !still_alive {
                        entry.backing = None;
                    }
                } else {
                    entry.non_passthrough_opens = entry.non_passthrough_opens.saturating_sub(1);
                }
                entry.non_passthrough_opens == 0 && entry.backing.is_none()
            } else {
                false
            };
            if remove {
                map.remove(&node_id);
            }
        }

        fn clear(&self) {
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }

    struct OpenHandle {
        node_id: u64,
        writable: bool,
        synthetic_empty: bool,
        /// `Arc<File>` cloned out of the DashMap before performing blocking I/O.
        /// Always opened WITHOUT `O_APPEND` so positional `write_at` and per-request
        /// atomic `pwritev2(..., RWF_APPEND)` both operate on the exact open FD
        /// across `fcntl(F_SETFL)`, `unlink`, and `rename`.
        file: Option<Arc<File>>,
        /// Active Tier-1 FUSE passthrough backing reference kept alive until `release`.
        backing: Option<Arc<BackingLease>>,
    }

    struct DirEntrySnapshot {
        ino: u64,
        generation: u64,
        kind: FileType,
        name: OsString,
        attr: FileAttr,
    }

    struct DirHandle {
        node_id: u64,
        entries: Mutex<Option<Arc<Vec<DirEntrySnapshot>>>>,
    }

    /// Core FUSE filesystem implementation bridging kernel requests to [`VfsCore`].
    pub(super) struct BerthFuseFs {
        vfs: Arc<VfsCore>,
        prefer_passthrough: bool,
        passthrough_supported: AtomicBool,
        passthrough_active: Arc<AtomicBool>,
        destroyed: Arc<(Mutex<bool>, Condvar)>,
        default_uid: u32,
        default_gid: u32,
        next_fh: AtomicU64,
        open_files: DashMap<u64, OpenHandle>,
        open_dirs: DashMap<u64, Arc<DirHandle>>,
        inode_io: InodeIoTable,
    }

    impl BerthFuseFs {
        pub(super) fn new(
            vfs: Arc<VfsCore>,
            prefer_passthrough: bool,
            passthrough_active: Arc<AtomicBool>,
            destroyed: Arc<(Mutex<bool>, Condvar)>,
        ) -> Self {
            Self {
                vfs,
                prefer_passthrough,
                passthrough_supported: AtomicBool::new(false),
                passthrough_active,
                destroyed,
                default_uid: rustix::process::geteuid().as_raw(),
                default_gid: rustix::process::getegid().as_raw(),
                next_fh: AtomicU64::new(1),
                open_files: DashMap::new(),
                open_dirs: DashMap::new(),
                inode_io: InodeIoTable::new(MAX_BACKING_IDS),
            }
        }

        fn alloc_fh(&self) -> u64 {
            self.next_fh.fetch_add(1, Ordering::Relaxed)
        }

        fn is_synthetic_never_index_ino(&self, ino: u64) -> bool {
            ino == SYNTHETIC_NEVER_INDEX_NODE_ID && self.vfs.synthesize_metadata_never_index()
        }

        fn synthetic_never_index_attr(&self) -> FileAttr {
            FileAttr {
                ino: INodeNo(SYNTHETIC_NEVER_INDEX_NODE_ID),
                size: 0,
                blocks: 0,
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                crtime: UNIX_EPOCH,
                kind: FileType::RegularFile,
                perm: 0o444,
                nlink: 1,
                uid: self.default_uid,
                gid: self.default_gid,
                rdev: 0,
                blksize: 4096,
                flags: 0,
            }
        }

        fn file_attr_from_meta(node_id: u64, meta: &fs::Metadata) -> io::Result<FileAttr> {
            let mut attr = FileAttr::try_from(meta)?;
            attr.ino = INodeNo(node_id);
            Ok(attr)
        }

        fn attr_for_node(&self, node: &NodeEntry) -> io::Result<FileAttr> {
            if self.is_synthetic_never_index_ino(node.node_id) {
                return Ok(self.synthetic_never_index_attr());
            }
            let meta = fs::symlink_metadata(&node.backing_path)?;
            Self::file_attr_from_meta(node.node_id, &meta)
        }

        /// Ensures `cage_home` exists before creating a top-level `CageOverlay` child
        /// (e.g. `/home/dev/.claude` or `/home/dev/.codex`).
        fn ensure_cage_root_exists(parent_id: u64, domain: BackingDomain, target: &Path) {
            if parent_id == ROOT_NODE_ID && domain == BackingDomain::CageOverlay {
                if let Some(cage_root) = target.parent() {
                    let _ = fs::create_dir_all(cage_root);
                }
            }
        }

        /// Opens a non-`O_APPEND` backing file for Tier-2 handles:
        /// prefers `VfsCore::open_cached_file` (which opens `O_RDWR` without `O_APPEND`
        /// so partial-page reads never fail with `EBADF` and positional `write_at` +
        /// per-request `pwritev2(..., RWF_APPEND)` share the exact open FD), falling back
        /// to dedicated `O_WRONLY` only if the backing file is strictly write-only (e.g. 0200).
        fn open_backing_for_tier2(
            &self,
            node: &NodeEntry,
            acc: OpenAccMode,
            writable: bool,
        ) -> io::Result<Arc<File>> {
            match self.vfs.open_cached_file(node.node_id, writable) {
                Ok(f) => Ok(f),
                Err(e)
                    if acc == OpenAccMode::O_WRONLY && e.raw_os_error() == Some(libc::EACCES) =>
                {
                    let f = OpenOptions::new()
                        .write(true)
                        .append(false)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&node.backing_path)?;
                    let meta = f.metadata()?;
                    if VfsCore::backing_key_from_meta(&meta) != node.backing_key {
                        return Err(io::Error::from_raw_os_error(libc::ESTALE));
                    }
                    Ok(Arc::new(f))
                }
                Err(e) => Err(e),
            }
        }

        /// Opens an FD suitable for registering a `FUSE_PASSTHROUGH` `BackingId`:
        /// prefers `O_RDWR` whenever permissions allow (so a subsequent writable open on
        /// the same inode can cleanly share the same `BackingId`), falling back to
        /// `O_RDONLY` for read-only or running-executable (`ETXTBSY`) files.
        fn open_fd_for_passthrough(&self, node: &NodeEntry, writable: bool) -> io::Result<Arc<File>> {
            match self.vfs.open_cached_file(node.node_id, true) {
                Ok(f) => Ok(f),
                Err(e)
                    if !writable
                        && matches!(
                            e.raw_os_error(),
                            Some(libc::EACCES | libc::EROFS | libc::EPERM | libc::ETXTBSY)
                        ) =>
                {
                    self.vfs.open_cached_file(node.node_id, false)
                }
                Err(e) => Err(e),
            }
        }

        /// Attempts to obtain or reuse a Tier-1 `BackingLease` for `node`.
        ///
        /// Returns `Some(lease)` when passthrough is active for this handle, or `None`
        /// when the caller should transparently serve the open in Tier-2 write-through.
        fn try_acquire_passthrough<F>(
            &self,
            node: &NodeEntry,
            fd_for_backing: &File,
            open_backing_fn: F,
        ) -> Option<Arc<BackingLease>>
        where
            F: FnOnce(BorrowedFd<'_>) -> io::Result<BackingId>,
        {
            if !self.passthrough_supported.load(Ordering::Acquire) {
                return self.inode_io.register_non_passthrough(node.node_id);
            }

            match self.inode_io.precheck_passthrough(node.node_id) {
                Ok(Some(existing)) => {
                    self.passthrough_active.store(true, Ordering::Release);
                    return Some(existing);
                }
                Ok(None) => {}
                Err(()) => {
                    return self.inode_io.register_non_passthrough(node.node_id);
                }
            }

            match open_backing_fn(fd_for_backing.as_fd()) {
                Ok(backing_id) => {
                    if let Some(lease) = self
                        .inode_io
                        .commit_passthrough_or_tier2(node.node_id, backing_id)
                    {
                        self.passthrough_active.store(true, Ordering::Release);
                        Some(lease)
                    } else {
                        None
                    }
                }
                Err(err) => {
                    self.handle_passthrough_open_error(&err);
                    self.inode_io.register_non_passthrough(node.node_id)
                }
            }
        }

        fn handle_passthrough_open_error(&self, err: &io::Error) {
            if is_permanent_passthrough_denial(err) {
                let was_enabled = self.passthrough_supported.swap(false, Ordering::AcqRel);
                if was_enabled {
                    tracing::debug!(
                        error = %err,
                        "FUSE_DEV_IOC_BACKING_OPEN denied; permanently latching Tier-2 write-through"
                    );
                }
            } else {
                tracing::trace!(
                    error = %err,
                    "per-file FUSE_DEV_IOC_BACKING_OPEN failed; falling back to Tier 2 for this open"
                );
            }
        }

        /// Builds a complete, deduplicated snapshot of directory entries for `ino`,
        /// filtering hidden paths and merging synthetic root overlay entries +
        /// `.metadata_never_index` on `ROOT_NODE_ID`.
        fn snapshot_dir_entries(&self, ino: u64) -> io::Result<Vec<DirEntrySnapshot>> {
            let dir_node = self.vfs.get_node(ino).ok_or_else(enoent_io)?;
            if !dir_node.is_dir {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }

            let dot_attr = self.attr_for_node(&dir_node)?;
            let parent_node = self
                .vfs
                .lookup_child(ino, OsStr::new(".."))
                .unwrap_or_else(|_| self.vfs.root_node());
            let dotdot_attr = self.attr_for_node(&parent_node).unwrap_or(dot_attr);

            let mut entries = Vec::with_capacity(32);
            let mut seen: HashSet<OsString> = HashSet::new();

            entries.push(DirEntrySnapshot {
                ino: dir_node.node_id,
                generation: dir_node.generation,
                kind: FileType::Directory,
                name: OsString::from("."),
                attr: dot_attr,
            });
            seen.insert(OsString::from("."));

            entries.push(DirEntrySnapshot {
                ino: parent_node.node_id,
                generation: parent_node.generation,
                kind: FileType::Directory,
                name: OsString::from(".."),
                attr: dotdot_attr,
            });
            seen.insert(OsString::from(".."));

            let read_dir = fs::read_dir(&dir_node.backing_path)?;
            for item in read_dir {
                let Ok(dent) = item else {
                    continue;
                };
                let name = dent.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                if self.vfs.is_synthetic_never_index(ino, &name) {
                    // Emitted cleanly in the synthetic root pass below without duplicates.
                    continue;
                }

                let child_path = dent.path();
                let Ok(meta) = fs::symlink_metadata(&child_path) else {
                    continue;
                };
                let key = VfsCore::backing_key_from_meta(&meta);
                if self.vfs.is_hidden_child(ino, &name, &child_path, Some(key)) {
                    continue;
                }

                let Ok(child_node) =
                    self.vfs
                        .register_path_with_meta(child_path, dir_node.domain, &meta)
                else {
                    continue;
                };
                let Ok(attr) = Self::file_attr_from_meta(child_node.node_id, &meta) else {
                    continue;
                };
                if seen.insert(name.clone()) {
                    entries.push(DirEntrySnapshot {
                        ino: child_node.node_id,
                        generation: child_node.generation,
                        kind: attr.kind,
                        name,
                        attr,
                    });
                }
            }

            if ino == ROOT_NODE_ID {
                for overlay_name in self.vfs.synthetic_root_overlay_names() {
                    if seen.contains(&overlay_name) {
                        continue;
                    }
                    let Ok(child_node) = self.vfs.lookup_child(ROOT_NODE_ID, &overlay_name) else {
                        continue;
                    };
                    let Ok(attr) = self.attr_for_node(&child_node) else {
                        continue;
                    };
                    seen.insert(overlay_name.clone());
                    entries.push(DirEntrySnapshot {
                        ino: child_node.node_id,
                        generation: child_node.generation,
                        kind: attr.kind,
                        name: overlay_name,
                        attr,
                    });
                }

                if self.vfs.synthesize_metadata_never_index() {
                    let never_name = OsString::from(METADATA_NEVER_INDEX_NAME);
                    if seen.insert(never_name.clone()) {
                        let attr = self.synthetic_never_index_attr();
                        entries.push(DirEntrySnapshot {
                            ino: SYNTHETIC_NEVER_INDEX_NODE_ID,
                            generation: self.vfs.fs_epoch(),
                            kind: FileType::RegularFile,
                            name: never_name,
                            attr,
                        });
                    }
                }
            }

            Ok(entries)
        }

        fn get_or_load_dir_snapshot(
            &self,
            ino: u64,
            fh: u64,
            offset: u64,
        ) -> io::Result<Arc<Vec<DirEntrySnapshot>>> {
            if let Some(dir_handle) = self.open_dirs.get(&fh).map(|r| Arc::clone(&*r)) {
                if offset != 0 {
                    let guard = dir_handle.entries.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(existing) = guard.as_ref() {
                        return Ok(Arc::clone(existing));
                    }
                }
                let snap = Arc::new(self.snapshot_dir_entries(dir_handle.node_id)?);
                let mut guard = dir_handle.entries.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(Arc::clone(&snap));
                return Ok(snap);
            }
            Ok(Arc::new(self.snapshot_dir_entries(ino)?))
        }

        /// Reads up to `size` bytes at `offset` from an open handle or cached FD, looping
        /// across short reads until `size` bytes are read or EOF is reached.
        fn read_bytes(&self, ino: u64, fh: u64, offset: u64, size: u32) -> io::Result<Vec<u8>> {
            if self.is_synthetic_never_index_ino(ino) {
                return Ok(Vec::new());
            }

            let handle_file = self
                .open_files
                .get(&fh)
                .and_then(|h| h.file.as_ref().map(Arc::clone));
            let file = match handle_file {
                Some(f) => f,
                None => self.vfs.open_cached_file(ino, false)?,
            };

            let target_len = (size as usize).min(MAX_READ_SIZE);
            let mut buf = vec![0u8; target_len];
            let mut total = 0usize;

            while total < target_len {
                match file.read_at(&mut buf[total..], offset.saturating_add(total as u64)) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.raw_os_error() == Some(libc::EBADF) && total == 0 => {
                        // Fallback if the handle was opened strictly `O_WRONLY` on a mode-0200
                        // file and the kernel still requested a read.
                        let ro = self.vfs.open_cached_file(ino, false)?;
                        return read_all_at(&ro, offset, target_len);
                    }
                    Err(e) => return Err(e),
                }
            }

            buf.truncate(total);
            Ok(buf)
        }

        /// Writes `data` respecting the LIVE per-request `O_APPEND` flag on `flags`
        /// (honoring dynamic `fcntl(F_SETFL)` toggles while preserving open FD identity
        /// across `unlink` and `rename`).
        ///
        /// Because open handles always hold non-`O_APPEND` descriptors:
        /// - Append writes use `pwritev2(..., RWF_APPEND)` (atomic kernel-level EOF
        ///   append on the exact open FD, with `/proc/self/fd/<fd>` `O_APPEND` fallback).
        /// - Positional writes (and `FUSE_WRITE_CACHE` page writeback) use `write_at`
        ///   on the exact open FD so Linux honors `offset`.
        fn write_bytes(
            &self,
            ino: u64,
            fh: u64,
            offset: u64,
            data: &[u8],
            write_flags: WriteFlags,
            flags: OpenFlags,
        ) -> io::Result<u32> {
            if self.is_synthetic_never_index_ino(ino) {
                return Err(io::Error::from_raw_os_error(libc::EROFS));
            }

            let handle_file = self
                .open_files
                .get(&fh)
                .and_then(|h| h.file.as_ref().map(Arc::clone));
            let file = match handle_file {
                Some(f) => f,
                None => self.vfs.open_cached_file(ino, true)?,
            };

            let is_append = !write_flags.contains(WriteFlags::FUSE_WRITE_CACHE)
                && (flags.0 & libc::O_APPEND) != 0;

            if is_append {
                write_append_on_fd(&file, data)
            } else {
                let mut total = 0usize;
                while total < data.len() {
                    match file.write_at(&data[total..], offset.saturating_add(total as u64)) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "positional write_at returned 0 bytes",
                            ));
                        }
                        Ok(n) => total += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                u32::try_from(total).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))
            }
        }
    }

    fn write_append_on_fd(file: &File, data: &[u8]) -> io::Result<u32> {
        let mut total = 0usize;
        while total < data.len() {
            let iov = [IoSlice::new(&data[total..])];
            match rustix::io::pwritev2(file, &iov, 0, rustix::io::ReadWriteFlags::APPEND) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "append write returned 0 bytes",
                    ));
                }
                Ok(n) => total += n,
                Err(rustix::io::Errno::INTR) => continue,
                Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS) => {
                    // Fallback for backing filesystems that reject `RWF_APPEND`: reopen the
                    // exact open inode via `/proc/self/fd/<fd>` with `O_APPEND` so open FD
                    // identity is preserved across `unlink`/`rename` without mutating `file`.
                    let proc_fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
                    let append_fd = rustix::fs::open(
                        &proc_fd_path,
                        OFlags::WRONLY | OFlags::APPEND | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(io::Error::from)?;
                    let mut append_file = File::from(append_fd);
                    while total < data.len() {
                        match append_file.write(&data[total..]) {
                            Ok(0) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "append write returned 0 bytes",
                                ));
                            }
                            Ok(n) => total += n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        u32::try_from(total).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))
    }

    fn read_all_at(file: &File, offset: u64, target_len: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; target_len];
        let mut total = 0usize;
        while total < target_len {
            match file.read_at(&mut buf[total..], offset.saturating_add(total as u64)) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        buf.truncate(total);
        Ok(buf)
    }

    fn enoent_io() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOENT)
    }

    fn rustix_errno(err: rustix::io::Errno) -> Errno {
        Errno::from_i32(err.raw_os_error())
    }

    fn time_or_now_to_timespec(val: Option<TimeOrNow>) -> rustix::fs::Timespec {
        match val {
            None => rustix::fs::Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            Some(TimeOrNow::Now) => rustix::fs::Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_NOW,
            },
            Some(TimeOrNow::SpecificTime(st)) => match st.duration_since(UNIX_EPOCH) {
                Ok(dur) => rustix::fs::Timespec {
                    tv_sec: dur.as_secs() as i64,
                    tv_nsec: dur.subsec_nanos() as i64,
                },
                Err(err) => {
                    let dur = err.duration();
                    let secs = dur.as_secs() as i64;
                    let nanos = dur.subsec_nanos() as i64;
                    if nanos == 0 {
                        rustix::fs::Timespec {
                            tv_sec: -secs,
                            tv_nsec: 0,
                        }
                    } else {
                        rustix::fs::Timespec {
                            tv_sec: -secs - 1,
                            tv_nsec: 1_000_000_000 - nanos,
                        }
                    }
                }
            },
        }
    }

    impl Filesystem for BerthFuseFs {
        fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
            let avail = config.capabilities();
            let desired = desired_init_capabilities(avail, self.prefer_passthrough);

            let tier2_only = desired - InitFlags::FUSE_PASSTHROUGH;
            if !tier2_only.is_empty() {
                if let Err(refused) = config.add_capabilities(tier2_only) {
                    // Add individually if any single flag was refused by fuser/kernel policy.
                    for bit in 0..64 {
                        let flag = InitFlags::from_bits_retain(1u64 << bit);
                        if tier2_only.contains(flag) && !refused.contains(flag) {
                            let _ = config.add_capabilities(flag);
                        }
                    }
                }
            }

            let _ = config.set_max_background(64);
            let _ = config.set_congestion_threshold(48);

            if desired.contains(InitFlags::FUSE_PASSTHROUGH) {
                if config.set_max_stack_depth(2).is_ok()
                    && config
                        .add_capabilities(InitFlags::FUSE_PASSTHROUGH)
                        .is_ok()
                {
                    self.passthrough_supported.store(true, Ordering::Release);
                }
            }

            Ok(())
        }

        fn destroy(&mut self) {
            self.open_files.clear();
            self.open_dirs.clear();
            self.inode_io.clear();

            let (lock, cvar) = &*self.destroyed;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            *guard = true;
            cvar.notify_all();
        }

        fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            let node = match self.vfs.lookup_child(parent.0, name) {
                Ok(n) => n,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            match self.attr_for_node(&node) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(node.generation)),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn getattr(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: Option<FileHandle>,
            reply: ReplyAttr,
        ) {
            if self.is_synthetic_never_index_ino(ino.0) {
                reply.attr(&TTL, &self.synthetic_never_index_attr());
                return;
            }

            if let Some(fh) = fh {
                let open_file = self
                    .open_files
                    .get(&fh.0)
                    .and_then(|h| h.file.as_ref().map(Arc::clone));
                if let Some(file) = open_file {
                    match file
                        .metadata()
                        .and_then(|m| Self::file_attr_from_meta(ino.0, &m))
                    {
                        Ok(attr) => {
                            reply.attr(&TTL, &attr);
                            return;
                        }
                        Err(e) => {
                            reply.error(Errno::from(e));
                            return;
                        }
                    }
                }
            }

            let Some(node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            match self.attr_for_node(&node) {
                Ok(attr) => reply.attr(&TTL, &attr),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn setattr(
            &self,
            _req: &Request,
            ino: INodeNo,
            mode: Option<u32>,
            uid: Option<u32>,
            gid: Option<u32>,
            size: Option<u64>,
            atime: Option<TimeOrNow>,
            mtime: Option<TimeOrNow>,
            _ctime: Option<SystemTime>,
            fh: Option<FileHandle>,
            _crtime: Option<SystemTime>,
            _chgtime: Option<SystemTime>,
            _bkuptime: Option<SystemTime>,
            _flags: Option<BsdFileFlags>,
            _kill_suid_gid: bool,
            reply: ReplyAttr,
        ) {
            if self.is_synthetic_never_index_ino(ino.0) {
                reply.error(Errno::EROFS);
                return;
            }

            let handle_info = fh.and_then(|h| {
                self.open_files
                    .get(&h.0)
                    .map(|entry| (entry.writable, entry.file.as_ref().map(Arc::clone)))
            });
            let handle_file = handle_info.as_ref().and_then(|(_, f)| f.as_ref().map(Arc::clone));
            let handle_writable = handle_info.as_ref().map(|(w, _)| *w).unwrap_or(false);

            let node = self.vfs.get_node(ino.0);
            if handle_file.is_none() && node.is_none() {
                reply.error(Errno::ENOENT);
                return;
            }

            if let Some(new_mode) = mode {
                let rmode = Mode::from_raw_mode(new_mode);
                let res = if let Some(ref file) = handle_file {
                    rustix::fs::fchmod(&**file, rmode)
                } else {
                    rustix::fs::chmod(&node.as_ref().unwrap().backing_path, rmode)
                };
                if let Err(e) = res {
                    reply.error(rustix_errno(e));
                    return;
                }
            }

            if uid.is_some() || gid.is_some() {
                let ruid = uid.filter(|&u| u != u32::MAX).map(Uid::from_raw);
                let rgid = gid.filter(|&g| g != u32::MAX).map(Gid::from_raw);
                if ruid.is_some() || rgid.is_some() {
                    let res = if let Some(ref file) = handle_file {
                        rustix::fs::fchown(&**file, ruid, rgid)
                    } else {
                        rustix::fs::chownat(
                            CWD,
                            &node.as_ref().unwrap().backing_path,
                            ruid,
                            rgid,
                            AtFlags::SYMLINK_NOFOLLOW,
                        )
                    };
                    if let Err(e) = res {
                        reply.error(rustix_errno(e));
                        return;
                    }
                }
            }

            if let Some(new_size) = size {
                let res: io::Result<()> = if handle_writable {
                    if let Some(ref file) = handle_file {
                        rustix::fs::ftruncate(&**file, new_size).map_err(io::Error::from)
                    } else {
                        self.vfs
                            .open_cached_file(ino.0, true)
                            .and_then(|f| rustix::fs::ftruncate(&*f, new_size).map_err(Into::into))
                    }
                } else {
                    self.vfs
                        .open_cached_file(ino.0, true)
                        .and_then(|f| rustix::fs::ftruncate(&*f, new_size).map_err(Into::into))
                };
                if let Err(e) = res {
                    reply.error(Errno::from(e));
                    return;
                }
            }

            if atime.is_some() || mtime.is_some() {
                let times = Timestamps {
                    last_access: time_or_now_to_timespec(atime),
                    last_modification: time_or_now_to_timespec(mtime),
                };
                let res = if let Some(ref file) = handle_file {
                    rustix::fs::futimens(&**file, &times)
                } else {
                    rustix::fs::utimensat(
                        CWD,
                        &node.as_ref().unwrap().backing_path,
                        &times,
                        AtFlags::SYMLINK_NOFOLLOW,
                    )
                };
                if let Err(e) = res {
                    reply.error(rustix_errno(e));
                    return;
                }
            }

            let attr_res = if let Some(ref file) = handle_file {
                file.metadata()
                    .and_then(|m| Self::file_attr_from_meta(ino.0, &m))
            } else {
                self.attr_for_node(node.as_ref().unwrap())
            };

            match attr_res {
                Ok(attr) => reply.attr(&TTL, &attr),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
            let Some(node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            match fs::read_link(&node.backing_path) {
                Ok(raw_target) => {
                    let rewritten = self.vfs.rewrite_readlink(raw_target.as_os_str());
                    reply.data(rewritten.as_bytes());
                }
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn mknod(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            mode: u32,
            umask: u32,
            _rdev: u32,
            _owner: Owner,
            reply: ReplyEntry,
        ) {
            let (target_path, domain) = match self.vfs.resolve_create_target(parent.0, name) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            Self::ensure_cage_root_exists(parent.0, domain, &target_path);

            let ftype = mode & libc::S_IFMT;
            let perm = Mode::from_raw_mode((mode & !umask) & 0o7777);

            let res = match ftype {
                0 | libc::S_IFREG => rustix::fs::open(
                    &target_path,
                    OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
                    perm,
                )
                .map(|_| ()),
                libc::S_IFIFO => rustix::fs::mkfifoat(CWD, &target_path, perm),
                _ => {
                    reply.error(Errno::EPERM);
                    return;
                }
            };

            if let Err(e) = res {
                reply.error(rustix_errno(e));
                return;
            }

            let node = match self.vfs.register_path(target_path, domain) {
                Ok(n) => n,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            match self.attr_for_node(&node) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(node.generation)),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn mkdir(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            mode: u32,
            umask: u32,
            _owner: Owner,
            reply: ReplyEntry,
        ) {
            let (target_path, domain) = match self.vfs.resolve_create_target(parent.0, name) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            Self::ensure_cage_root_exists(parent.0, domain, &target_path);

            let perm = Mode::from_raw_mode((mode & !umask) & 0o7777);
            if let Err(e) = rustix::fs::mkdir(&target_path, perm) {
                reply.error(rustix_errno(e));
                return;
            }

            let node = match self.vfs.register_path(target_path, domain) {
                Ok(n) => n,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            match self.attr_for_node(&node) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(node.generation)),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            let (target_path, _domain) = match self.vfs.resolve_create_target(parent.0, name) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            let existing_id = self
                .vfs
                .lookup_child(parent.0, name)
                .ok()
                .map(|n| n.node_id);

            match rustix::fs::unlink(&target_path) {
                Ok(()) => {
                    if let Some(id) = existing_id {
                        self.vfs.invalidate_fd(id);
                    }
                    reply.ok();
                }
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            let (target_path, _domain) = match self.vfs.resolve_create_target(parent.0, name) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            match rustix::fs::rmdir(&target_path) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn symlink(
            &self,
            _req: &Request,
            parent: INodeNo,
            link_name: &OsStr,
            target: &Path,
            _owner: Owner,
            reply: ReplyEntry,
        ) {
            let (link_path, domain) = match self.vfs.resolve_create_target(parent.0, link_name) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            Self::ensure_cage_root_exists(parent.0, domain, &link_path);

            let host_target = self.vfs.rewrite_symlink_target(target.as_os_str());
            if let Err(e) = rustix::fs::symlink(host_target.as_os_str(), &link_path) {
                reply.error(rustix_errno(e));
                return;
            }

            let node = match self.vfs.register_path(link_path, domain) {
                Ok(n) => n,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            match self.attr_for_node(&node) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(node.generation)),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn rename(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            newparent: INodeNo,
            newname: &OsStr,
            flags: RenameFlags,
            _owner: Option<Owner>,
            reply: ReplyEmpty,
        ) {
            let supported = RenameFlags::RENAME_NOREPLACE | RenameFlags::RENAME_EXCHANGE;
            if !(flags - supported).is_empty() {
                reply.error(Errno::EINVAL);
                return;
            }

            let (src_path, dst_path, domain) = match self
                .vfs
                .resolve_rename_or_link_pair(parent.0, name, newparent.0, newname)
            {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };

            let src_key = match fs::symlink_metadata(&src_path) {
                Ok(m) => VfsCore::backing_key_from_meta(&m),
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            let existing_dst_node = self.vfs.lookup_child(newparent.0, newname).ok();
            let dst_key_before = fs::symlink_metadata(&dst_path)
                .ok()
                .map(|m| VfsCore::backing_key_from_meta(&m));

            let res = if flags.is_empty() {
                rustix::fs::rename(&src_path, &dst_path)
            } else {
                let mut rflags = RustixRenameFlags::empty();
                if flags.contains(RenameFlags::RENAME_NOREPLACE) {
                    rflags |= RustixRenameFlags::NOREPLACE;
                }
                if flags.contains(RenameFlags::RENAME_EXCHANGE) {
                    rflags |= RustixRenameFlags::EXCHANGE;
                }
                rustix::fs::renameat_with(CWD, &src_path, CWD, &dst_path, rflags)
            };

            if let Err(e) = res {
                reply.error(rustix_errno(e));
                return;
            }

            if flags.contains(RenameFlags::RENAME_EXCHANGE) {
                let dst_key = dst_key_before.or_else(|| {
                    fs::symlink_metadata(&src_path)
                        .ok()
                        .map(|m| VfsCore::backing_key_from_meta(&m))
                });
                if let Some(dst_key) = dst_key {
                    self.vfs.update_paths_after_exchange(
                        src_key, dst_key, domain, src_path, dst_path,
                    );
                } else {
                    self.vfs
                        .update_path_after_rename(src_key, domain, dst_path);
                }
            } else {
                self.vfs
                    .update_path_after_rename(src_key, domain, dst_path);
                if let Some(overwritten) = existing_dst_node {
                    if overwritten.backing_key != src_key {
                        self.vfs.invalidate_fd(overwritten.node_id);
                    }
                }
            }

            reply.ok();
        }

        fn link(
            &self,
            _req: &Request,
            ino: INodeNo,
            newparent: INodeNo,
            newname: &OsStr,
            reply: ReplyEntry,
        ) {
            if self.is_synthetic_never_index_ino(ino.0) {
                reply.error(Errno::EROFS);
                return;
            }
            let Some(src_node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            let (dst_path, dst_domain) = match self.vfs.resolve_create_target(newparent.0, newname)
            {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            if src_node.domain != dst_domain {
                reply.error(Errno::EXDEV);
                return;
            }
            Self::ensure_cage_root_exists(newparent.0, dst_domain, &dst_path);

            if let Err(e) =
                rustix::fs::linkat(CWD, &src_node.backing_path, CWD, &dst_path, AtFlags::empty())
            {
                reply.error(rustix_errno(e));
                return;
            }

            let node = match self.vfs.register_path(dst_path, dst_domain) {
                Ok(n) => n,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            match self.attr_for_node(&node) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(node.generation)),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn open(
            &self,
            _req: &Request,
            ino: INodeNo,
            flags: OpenFlags,
            _kill_suid_gid: bool,
            reply: ReplyOpen,
        ) {
            let acc = flags.acc_mode();
            let writable = matches!(acc, OpenAccMode::O_WRONLY | OpenAccMode::O_RDWR);

            if self.is_synthetic_never_index_ino(ino.0) {
                if writable {
                    reply.error(Errno::EROFS);
                    return;
                }
                let fh = self.alloc_fh();
                self.open_files.insert(
                    fh,
                    OpenHandle {
                        node_id: ino.0,
                        writable: false,
                        synthetic_empty: true,
                        file: None,
                        backing: None,
                    },
                );
                reply.opened(FileHandle(fh), FopenFlags::empty());
                return;
            }

            let Some(node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            if node.is_dir {
                reply.error(Errno::EISDIR);
                return;
            }

            let file = match self.open_backing_for_tier2(&node, acc, writable) {
                Ok(f) => f,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };

            let is_regular = file
                .metadata()
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);

            let backing_lease = if is_regular {
                let backing_fd = if self.passthrough_supported.load(Ordering::Acquire) {
                    self.open_fd_for_passthrough(&node, writable)
                        .unwrap_or_else(|_| Arc::clone(&file))
                } else {
                    Arc::clone(&file)
                };
                self.try_acquire_passthrough(&node, &backing_fd, |fd| reply.open_backing(fd))
            } else {
                self.inode_io.register_non_passthrough(node.node_id)
            };

            let fh = self.alloc_fh();
            if let Some(lease) = backing_lease {
                let lease_for_reply = Arc::clone(&lease);
                self.open_files.insert(
                    fh,
                    OpenHandle {
                        node_id: node.node_id,
                        writable,
                        synthetic_empty: false,
                        file: Some(file),
                        backing: Some(lease),
                    },
                );
                reply.opened_passthrough(FileHandle(fh), FopenFlags::empty(), &lease_for_reply.id);
            } else {
                self.open_files.insert(
                    fh,
                    OpenHandle {
                        node_id: node.node_id,
                        writable,
                        synthetic_empty: false,
                        file: Some(file),
                        backing: None,
                    },
                );
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
        }

        fn create(
            &self,
            _req: &Request,
            parent: INodeNo,
            name: &OsStr,
            mode: u32,
            umask: u32,
            flags: i32,
            _kill_suid_gid: bool,
            _owner: Owner,
            reply: ReplyCreate,
        ) {
            let (target_path, domain) = match self.vfs.resolve_create_target(parent.0, name) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            Self::ensure_cage_root_exists(parent.0, domain, &target_path);

            let open_flags = OpenFlags(flags);
            let acc = open_flags.acc_mode();
            let writable = matches!(acc, OpenAccMode::O_WRONLY | OpenAccMode::O_RDWR);
            let excl = (flags & libc::O_EXCL) != 0;
            let trunc = (flags & libc::O_TRUNC) != 0;
            let perm = Mode::from_raw_mode((mode & !umask) & 0o7777);

            // Never set `O_APPEND` on the backing FD: `write_bytes` honors the live
            // per-request `O_APPEND` flag via `pwritev2(..., RWF_APPEND)` vs `write_at`.
            let mut base_oflags = OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            if excl {
                base_oflags |= OFlags::EXCL;
            }
            if trunc {
                base_oflags |= OFlags::TRUNC;
            }

            // Prefer `O_RDWR` so partial-page reads on `O_WRONLY | O_CREAT` files never fail
            // with `EBADF`; fall back to exact requested access mode on `EACCES`.
            let owned_fd = match rustix::fs::open(&target_path, base_oflags | OFlags::RDWR, perm) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::ACCESS) => {
                    let exact = match acc {
                        OpenAccMode::O_RDONLY => OFlags::RDONLY,
                        OpenAccMode::O_WRONLY => OFlags::WRONLY,
                        OpenAccMode::O_RDWR => OFlags::RDWR,
                    };
                    match rustix::fs::open(&target_path, base_oflags | exact, perm) {
                        Ok(fd) => fd,
                        Err(e) => {
                            reply.error(rustix_errno(e));
                            return;
                        }
                    }
                }
                Err(e) => {
                    reply.error(rustix_errno(e));
                    return;
                }
            };

            let file = Arc::new(File::from(owned_fd));
            let meta = match file.metadata() {
                Ok(m) => m,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            let node = match self
                .vfs
                .register_path_with_meta(target_path, domain, &meta)
            {
                Ok(n) => n,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            let attr = match Self::file_attr_from_meta(node.node_id, &meta) {
                Ok(a) => a,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };

            let backing_lease =
                self.try_acquire_passthrough(&node, &file, |fd| reply.open_backing(fd));
            let fh = self.alloc_fh();

            if let Some(lease) = backing_lease {
                let lease_for_reply = Arc::clone(&lease);
                self.open_files.insert(
                    fh,
                    OpenHandle {
                        node_id: node.node_id,
                        writable,
                        synthetic_empty: false,
                        file: Some(file),
                        backing: Some(lease),
                    },
                );
                reply.created_passthrough(
                    &TTL,
                    &attr,
                    Generation(node.generation),
                    FileHandle(fh),
                    FopenFlags::empty(),
                    &lease_for_reply.id,
                );
            } else {
                self.open_files.insert(
                    fh,
                    OpenHandle {
                        node_id: node.node_id,
                        writable,
                        synthetic_empty: false,
                        file: Some(file),
                        backing: None,
                    },
                );
                reply.created(
                    &TTL,
                    &attr,
                    Generation(node.generation),
                    FileHandle(fh),
                    FopenFlags::empty(),
                );
            }
        }

        fn read(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            size: u32,
            _flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
            reply: ReplyData,
        ) {
            match self.read_bytes(ino.0, fh.0, offset, size) {
                Ok(buf) => reply.data(&buf),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn write(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            data: &[u8],
            write_flags: WriteFlags,
            flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
            reply: ReplyWrite,
        ) {
            match self.write_bytes(ino.0, fh.0, offset, data, write_flags, flags) {
                Ok(written) => reply.written(written),
                Err(e) => reply.error(Errno::from(e)),
            }
        }

        fn flush(
            &self,
            _req: &Request,
            _ino: INodeNo,
            _fh: FileHandle,
            _lock_owner: LockOwner,
            reply: ReplyEmpty,
        ) {
            reply.ok();
        }

        fn release(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            _flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
            _flush: bool,
            reply: ReplyEmpty,
        ) {
            if let Some((_, mut handle)) = self.open_files.remove(&fh.0) {
                if !handle.synthetic_empty {
                    let was_passthrough = handle.backing.is_some();
                    // Drop the strong BackingLease before updating InodeIoTable so Weak::upgrade
                    // sees whether any other handles still hold this BackingId.
                    drop(handle.backing.take());
                    self.inode_io
                        .release_handle(handle.node_id, was_passthrough);
                }
            }
            reply.ok();
        }

        fn fsync(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            datasync: bool,
            reply: ReplyEmpty,
        ) {
            if self.is_synthetic_never_index_ino(ino.0) {
                reply.ok();
                return;
            }
            let file = self
                .open_files
                .get(&fh.0)
                .and_then(|h| h.file.as_ref().map(Arc::clone))
                .or_else(|| self.vfs.open_cached_file(ino.0, false).ok());

            let Some(file) = file else {
                reply.error(Errno::EBADF);
                return;
            };
            let res = if datasync {
                rustix::fs::fdatasync(&*file)
            } else {
                rustix::fs::fsync(&*file)
            };
            match res {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
            let Some(node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            if !node.is_dir {
                reply.error(Errno::ENOTDIR);
                return;
            }
            if let Err(e) = fs::read_dir(&node.backing_path) {
                reply.error(Errno::from(e));
                return;
            }

            let fh = self.alloc_fh();
            self.open_dirs.insert(
                fh,
                Arc::new(DirHandle {
                    node_id: ino.0,
                    entries: Mutex::new(None),
                }),
            );
            reply.opened(FileHandle(fh), FopenFlags::empty());
        }

        fn readdir(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            mut reply: ReplyDirectory,
        ) {
            let entries = match self.get_or_load_dir_snapshot(ino.0, fh.0, offset) {
                Ok(e) => e,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            for (idx, entry) in entries.iter().enumerate().skip(offset as usize) {
                if reply.add(INodeNo(entry.ino), (idx + 1) as u64, entry.kind, &entry.name) {
                    break;
                }
            }
            reply.ok();
        }

        fn readdirplus(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            mut reply: ReplyDirectoryPlus,
        ) {
            let entries = match self.get_or_load_dir_snapshot(ino.0, fh.0, offset) {
                Ok(e) => e,
                Err(e) => {
                    reply.error(Errno::from(e));
                    return;
                }
            };
            for (idx, entry) in entries.iter().enumerate().skip(offset as usize) {
                if reply.add(
                    INodeNo(entry.ino),
                    (idx + 1) as u64,
                    &entry.name,
                    &TTL,
                    &entry.attr,
                    Generation(entry.generation),
                ) {
                    break;
                }
            }
            reply.ok();
        }

        fn releasedir(
            &self,
            _req: &Request,
            _ino: INodeNo,
            fh: FileHandle,
            _flags: OpenFlags,
            reply: ReplyEmpty,
        ) {
            self.open_dirs.remove(&fh.0);
            reply.ok();
        }

        fn fsyncdir(
            &self,
            _req: &Request,
            ino: INodeNo,
            _fh: FileHandle,
            datasync: bool,
            reply: ReplyEmpty,
        ) {
            let Some(node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            let fd = match rustix::fs::open(
                &node.backing_path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(f) => f,
                Err(e) => {
                    reply.error(rustix_errno(e));
                    return;
                }
            };
            let res = if datasync {
                rustix::fs::fdatasync(&fd)
            } else {
                rustix::fs::fsync(&fd)
            };
            match res {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn statfs(&self, _req: &Request, ino: INodeNo, reply: ReplyStatfs) {
            let node = self
                .vfs
                .get_node(ino.0)
                .unwrap_or_else(|| self.vfs.root_node());
            match rustix::fs::statfs(&node.backing_path) {
                Ok(st) => {
                    let bsize = st.f_bsize as u32;
                    let frsize = if st.f_frsize > 0 {
                        st.f_frsize as u32
                    } else {
                        bsize
                    };
                    reply.statfs(
                        st.f_blocks,
                        st.f_bfree,
                        st.f_bavail,
                        st.f_files,
                        st.f_ffree,
                        bsize,
                        st.f_namelen as u32,
                        frsize,
                    );
                }
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
            if self.is_synthetic_never_index_ino(ino.0) {
                if mask.contains(AccessFlags::W_OK) || mask.contains(AccessFlags::X_OK) {
                    reply.error(Errno::EACCES);
                } else {
                    reply.ok();
                }
                return;
            }
            let Some(node) = self.vfs.get_node(ino.0) else {
                reply.error(Errno::ENOENT);
                return;
            };
            let mut rmask = Access::empty();
            if mask.contains(AccessFlags::R_OK) {
                rmask |= Access::READ_OK;
            }
            if mask.contains(AccessFlags::W_OK) {
                rmask |= Access::WRITE_OK;
            }
            if mask.contains(AccessFlags::X_OK) {
                rmask |= Access::EXEC_OK;
            }
            match rustix::fs::access(&node.backing_path, rmask) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn fallocate(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            offset: u64,
            length: u64,
            mode: i32,
            reply: ReplyEmpty,
        ) {
            if self.is_synthetic_never_index_ino(ino.0) {
                reply.error(Errno::EROFS);
                return;
            }
            let file = self
                .open_files
                .get(&fh.0)
                .and_then(|h| h.file.as_ref().map(Arc::clone))
                .or_else(|| self.vfs.open_cached_file(ino.0, true).ok());

            let Some(file) = file else {
                reply.error(Errno::EBADF);
                return;
            };
            let rmode = FallocateFlags::from_bits_retain(mode as u32);
            match rustix::fs::fallocate(&*file, rmode, offset, length) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(rustix_errno(e)),
            }
        }

        fn lseek(
            &self,
            _req: &Request,
            ino: INodeNo,
            fh: FileHandle,
            offset: i64,
            whence: i32,
            reply: ReplyLseek,
        ) {
            if self.is_synthetic_never_index_ino(ino.0) {
                match whence {
                    libc::SEEK_SET | libc::SEEK_CUR | libc::SEEK_END if offset == 0 => {
                        reply.offset(0);
                    }
                    libc::SEEK_HOLE if offset == 0 => reply.offset(0),
                    libc::SEEK_DATA | libc::SEEK_HOLE => reply.error(Errno::ENXIO),
                    _ => reply.error(Errno::EINVAL),
                }
                return;
            }

            let seek_from = match whence {
                libc::SEEK_SET => match u64::try_from(offset) {
                    Ok(o) => SeekFrom::Start(o),
                    Err(_) => {
                        reply.error(Errno::EINVAL);
                        return;
                    }
                },
                libc::SEEK_CUR => SeekFrom::Current(offset),
                libc::SEEK_END => SeekFrom::End(offset),
                libc::SEEK_DATA => match u64::try_from(offset) {
                    Ok(o) => SeekFrom::Data(o),
                    Err(_) => {
                        reply.error(Errno::EINVAL);
                        return;
                    }
                },
                libc::SEEK_HOLE => match u64::try_from(offset) {
                    Ok(o) => SeekFrom::Hole(o),
                    Err(_) => {
                        reply.error(Errno::EINVAL);
                        return;
                    }
                },
                _ => {
                    reply.error(Errno::EINVAL);
                    return;
                }
            };

            let file = self
                .open_files
                .get(&fh.0)
                .and_then(|h| h.file.as_ref().map(Arc::clone))
                .or_else(|| self.vfs.open_cached_file(ino.0, false).ok());

            let Some(file) = file else {
                reply.error(Errno::EBADF);
                return;
            };

            match rustix::fs::seek(&*file, seek_from) {
                Ok(pos) => match i64::try_from(pos) {
                    Ok(signed) => reply.offset(signed),
                    Err(_) => reply.error(Errno::EOVERFLOW),
                },
                Err(e) => reply.error(rustix_errno(e)),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::projection::ProjectionTable;
        use crate::vfs_core::{RootOverlayMode, VfsCoreConfig};

        fn make_test_fs(
            synthesize_never_index: bool,
        ) -> (TempDir, PathBuf, PathBuf, Arc<VfsCore>, BerthFuseFs) {
            let root_tmp = tempfile::tempdir().unwrap();
            let host_home = root_tmp.path().join("host_home");
            let cage_home = root_tmp.path().join("cage_home");
            let secret_dir = host_home.join(".config").join("berth");
            fs::create_dir_all(&secret_dir).unwrap();
            fs::create_dir_all(&cage_home).unwrap();

            let proj = Arc::new(ProjectionTable::for_linux(host_home.clone(), vec![]));
            let vfs = Arc::new(
                VfsCore::new(VfsCoreConfig {
                    backing_root: host_home.clone(),
                    projection: proj,
                    overlay_mode: RootOverlayMode::RedirectToCage(cage_home.clone()),
                    hidden_host_paths: vec![secret_dir],
                    synthesize_metadata_never_index: synthesize_never_index,
                    fd_cache_capacity: 64,
                })
                .unwrap(),
            );
            let fs_impl = BerthFuseFs::new(
                Arc::clone(&vfs),
                true,
                Arc::new(AtomicBool::new(false)),
                Arc::new((Mutex::new(false), Condvar::new())),
            );
            (root_tmp, host_home, cage_home, vfs, fs_impl)
        }

        #[test]
        fn init_capabilities_never_requests_writeback_cache() {
            let all = InitFlags::all();
            let with_pt = desired_init_capabilities(all, true);
            assert!(!with_pt.contains(InitFlags::FUSE_WRITEBACK_CACHE));
            assert!(with_pt.contains(InitFlags::FUSE_PASSTHROUGH));
            assert!(with_pt.contains(InitFlags::FUSE_ASYNC_READ));
            assert!(with_pt.contains(InitFlags::FUSE_DO_READDIRPLUS));
            assert!(with_pt.contains(InitFlags::FUSE_READDIRPLUS_AUTO));
            assert!(with_pt.contains(InitFlags::FUSE_PARALLEL_DIROPS));
            assert!(with_pt.contains(InitFlags::FUSE_CACHE_SYMLINKS));
            assert!(with_pt.contains(InitFlags::FUSE_AUTO_INVAL_DATA));

            let without_pt = desired_init_capabilities(all, false);
            assert!(!without_pt.contains(InitFlags::FUSE_WRITEBACK_CACHE));
            assert!(!without_pt.contains(InitFlags::FUSE_PASSTHROUGH));

            // Older kernel without FUSE_PASSTHROUGH advertised.
            let old_kernel = InitFlags::FUSE_ASYNC_READ | InitFlags::FUSE_WRITEBACK_CACHE;
            let negotiated = desired_init_capabilities(old_kernel, true);
            assert_eq!(negotiated, InitFlags::FUSE_ASYNC_READ);
        }

        #[test]
        fn helper_arg_parsing_roundtrip_and_validation() {
            let args: Vec<String> = [
                "--sock",
                "/tmp/a.sock",
                "--mountpoint=/tmp/mp",
                "--uid",
                "1000",
                "--gid=1000",
                "--fs-name",
                "berth-home",
            ]
            .into_iter()
            .map(String::from)
            .collect();
            let parsed = parse_helper_args(&args).unwrap();
            assert_eq!(parsed.sock, PathBuf::from("/tmp/a.sock"));
            assert_eq!(parsed.mountpoint, PathBuf::from("/tmp/mp"));
            assert_eq!(parsed.uid, 1000);
            assert_eq!(parsed.gid, 1000);
            assert_eq!(parsed.fs_name, "berth-home");

            assert!(parse_helper_args(&[]).is_err());
            assert!(parse_helper_args(&["--bogus".into()]).is_err());
        }

        #[test]
        fn readdir_snapshot_merges_overlay_hides_secrets_and_never_duplicates() {
            let (_tmp, host_home, cage_home, vfs, fs_impl) = make_test_fs(true);

            fs::write(host_home.join("readme.txt"), b"hello").unwrap();
            // Real host `.claude` MUST be hidden; cage `.claude` and `.codex` MUST appear once.
            fs::create_dir_all(host_home.join(".claude")).unwrap();
            fs::write(host_home.join(".claude").join("host_secret"), b"nope").unwrap();
            fs::create_dir_all(cage_home.join(".claude")).unwrap();
            fs::write(cage_home.join(".claude").join("cage_token"), b"ok").unwrap();
            fs::create_dir_all(cage_home.join(".codex")).unwrap();

            let entries = fs_impl.snapshot_dir_entries(ROOT_NODE_ID).unwrap();
            let names: Vec<String> = entries
                .iter()
                .map(|e| e.name.to_string_lossy().into_owned())
                .collect();

            assert!(names.contains(&".".to_string()));
            assert!(names.contains(&"..".to_string()));
            assert!(names.contains(&"readme.txt".to_string()));
            assert!(names.contains(&".claude".to_string()));
            assert!(names.contains(&".codex".to_string()));
            assert!(names.contains(&".metadata_never_index".to_string()));

            // No duplicate `.claude` entry even though it exists in both host_home and cage_home.
            assert_eq!(names.iter().filter(|n| n.as_str() == ".claude").count(), 1);

            // Verify `.claude` resolves to cage_home, NOT host_home.
            let claude_snap = entries.iter().find(|e| e.name == ".claude").unwrap();
            let claude_node = vfs.get_node(claude_snap.ino).unwrap();
            assert_eq!(claude_node.domain, BackingDomain::CageOverlay);
            assert!(claude_node.backing_path.starts_with(fs::canonicalize(&cage_home).unwrap()));

            // Verify `.metadata_never_index` uses fixed synthetic node ID & read-only attrs.
            let never_snap = entries
                .iter()
                .find(|e| e.name == ".metadata_never_index")
                .unwrap();
            assert_eq!(never_snap.ino, SYNTHETIC_NEVER_INDEX_NODE_ID);
            assert_eq!(never_snap.attr.size, 0);
            assert_eq!(never_snap.attr.perm, 0o444);

            // Verify hidden `.config/berth` is absent inside `.config` readdir.
            let config_node = vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".config")).unwrap();
            let config_entries = fs_impl.snapshot_dir_entries(config_node.node_id).unwrap();
            assert!(
                !config_entries.iter().any(|e| e.name == "berth"),
                "hidden berth config directory must not appear in readdir"
            );
        }

        #[test]
        fn positional_write_vs_o_append_and_o_wronly_read_upgrade() {
            let (_tmp, host_home, _cage_home, vfs, fs_impl) = make_test_fs(false);
            let file_path = host_home.join("data.log");
            fs::write(&file_path, b"0123456789").unwrap();

            let node = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("data.log")).unwrap();

            // 1. O_WRONLY open on mode-0644 file upgrades internally to O_RDWR so partial-page
            //    reads succeed without EBADF.
            let fh_wronly = fs_impl.alloc_fh();
            let wronly_file = fs_impl
                .open_backing_for_tier2(&node, OpenAccMode::O_WRONLY, true)
                .unwrap();
            fs_impl.open_files.insert(
                fh_wronly,
                OpenHandle {
                    node_id: node.node_id,
                    writable: true,
                    synthetic_empty: false,
                    file: Some(wronly_file),
                    backing: None,
                },
            );
            let read_back = fs_impl.read_bytes(node.node_id, fh_wronly, 2, 4).unwrap();
            assert_eq!(&read_back, b"2345");

            // 2. Positional write overwrites at exact offset 2 without jumping to EOF.
            let n = fs_impl
                .write_bytes(
                    node.node_id,
                    fh_wronly,
                    2,
                    b"ABCD",
                    WriteFlags::empty(),
                    OpenFlags(libc::O_WRONLY),
                )
                .unwrap();
            assert_eq!(n, 4);
            assert_eq!(fs::read(&file_path).unwrap(), b"01ABCD6789");

            // 3. O_APPEND write appends atomically to real EOF even after external host write.
            let fh_append = fs_impl.alloc_fh();
            let append_file = fs_impl
                .open_backing_for_tier2(&node, OpenAccMode::O_WRONLY, true)
                .unwrap();
            fs_impl.open_files.insert(
                fh_append,
                OpenHandle {
                    node_id: node.node_id,
                    writable: true,
                    synthetic_empty: false,
                    file: Some(append_file),
                    backing: None,
                },
            );
            // Simulate concurrent host editor extending the file externally.
            let mut ext = OpenOptions::new().append(true).open(&file_path).unwrap();
            ext.write_all(b"-HOST").unwrap();

            let n = fs_impl
                .write_bytes(
                    node.node_id,
                    fh_append,
                    0, // stale offset MUST be ignored by O_APPEND!
                    b"-GUEST",
                    WriteFlags::empty(),
                    OpenFlags(libc::O_WRONLY | libc::O_APPEND),
                )
                .unwrap();
            assert_eq!(n, 6);
            assert_eq!(fs::read(&file_path).unwrap(), b"01ABCD6789-HOST-GUEST");

            // 4. Clearing O_APPEND via `fcntl(F_SETFL)` switches the SAME handle back to
            //    positional write at `offset` (no stale open-time append flag!).
            let n = fs_impl
                .write_bytes(
                    node.node_id,
                    fh_append,
                    2,
                    b"WXYZ",
                    WriteFlags::empty(),
                    OpenFlags(libc::O_WRONLY),
                )
                .unwrap();
            assert_eq!(n, 4);
            assert_eq!(fs::read(&file_path).unwrap(), b"01WXYZ6789-HOST-GUEST");

            // 5. Unlink + replace at original path while handle remains open: BOTH append
            //    and positional writes MUST stay bound to the original unlinked inode!
            fs::remove_file(&file_path).unwrap();
            vfs.invalidate_fd(node.node_id);
            fs::write(&file_path, b"REPLACEMENT_DECOY").unwrap();

            let n = fs_impl
                .write_bytes(
                    node.node_id,
                    fh_append,
                    0,
                    b"-UNLINKED",
                    WriteFlags::empty(),
                    OpenFlags(libc::O_WRONLY | libc::O_APPEND),
                )
                .unwrap();
            assert_eq!(n, 9);

            // Page-cache writeback (`FUSE_WRITE_CACHE`) is always positional even if
            // `flags` contains `O_APPEND`.
            let n = fs_impl
                .write_bytes(
                    node.node_id,
                    fh_append,
                    0,
                    b"ZZ",
                    WriteFlags::FUSE_WRITE_CACHE,
                    OpenFlags(libc::O_WRONLY | libc::O_APPEND),
                )
                .unwrap();
            assert_eq!(n, 2);

            let unlinked_content = fs_impl.read_bytes(node.node_id, fh_append, 0, 64).unwrap();
            assert_eq!(&unlinked_content, b"ZZWXYZ6789-HOST-GUEST-UNLINKED");
            assert_eq!(fs::read(&file_path).unwrap(), b"REPLACEMENT_DECOY");
        }

        #[test]
        fn dir_handle_shares_arc_snapshot_across_readdir_pages() {
            let (_tmp, host_home, _cage_home, _vfs, fs_impl) = make_test_fs(false);
            fs::write(host_home.join("a.txt"), b"a").unwrap();
            fs::write(host_home.join("b.txt"), b"b").unwrap();

            let fh = fs_impl.alloc_fh();
            fs_impl.open_dirs.insert(
                fh,
                Arc::new(DirHandle {
                    node_id: ROOT_NODE_ID,
                    entries: Mutex::new(None),
                }),
            );

            let page0 = fs_impl
                .get_or_load_dir_snapshot(ROOT_NODE_ID, fh, 0)
                .unwrap();
            let page1 = fs_impl
                .get_or_load_dir_snapshot(ROOT_NODE_ID, fh, 1)
                .unwrap();
            assert!(
                Arc::ptr_eq(&page0, &page1),
                "subsequent readdir pages must share the cached Arc without cloning the Vec"
            );

            // Rewinding to offset 0 refreshes the snapshot.
            let refreshed = fs_impl
                .get_or_load_dir_snapshot(ROOT_NODE_ID, fh, 0)
                .unwrap();
            assert!(!Arc::ptr_eq(&page0, &refreshed));
        }

        #[test]
        fn passthrough_eperm_permanently_latches_tier2_while_transient_does_not() {
            let (_tmp, _host_home, _cage_home, _vfs, fs_impl) = make_test_fs(false);
            fs_impl.passthrough_supported.store(true, Ordering::Release);

            // Transient per-file error (e.g. EXDEV / EINVAL) does NOT latch off globally.
            fs_impl.handle_passthrough_open_error(&io::Error::from_raw_os_error(libc::EXDEV));
            assert!(fs_impl.passthrough_supported.load(Ordering::Acquire));

            // Kernel EPERM (unprivileged without init_user_ns CAP_SYS_ADMIN) latches off permanently.
            fs_impl.handle_passthrough_open_error(&io::Error::from_raw_os_error(libc::EPERM));
            assert!(!fs_impl.passthrough_supported.load(Ordering::Acquire));

            // Non-passthrough open blocks passthrough precheck until released.
            assert!(fs_impl.inode_io.register_non_passthrough(101).is_none());
            assert!(fs_impl.inode_io.precheck_passthrough(101).is_err());
            fs_impl.inode_io.release_handle(101, false);
            assert!(fs_impl.inode_io.precheck_passthrough(101).is_ok());
            assert_eq!(fs_impl.inode_io.active_backing_count(), 0);
        }

        #[test]
        fn synthetic_never_index_read_is_empty_and_write_returns_erofs() {
            let (_tmp, _host_home, _cage_home, _vfs, fs_impl) = make_test_fs(true);
            let data = fs_impl
                .read_bytes(SYNTHETIC_NEVER_INDEX_NODE_ID, 0, 0, 4096)
                .unwrap();
            assert!(data.is_empty());

            let err = fs_impl
                .write_bytes(
                    SYNTHETIC_NEVER_INDEX_NODE_ID,
                    0,
                    0,
                    b"x",
                    WriteFlags::empty(),
                    OpenFlags(libc::O_WRONLY),
                )
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EROFS));
        }

        #[test]
        #[ignore = "requires live Linux FUSE kernel mount (/dev/fuse)"]
        fn live_fuse_standalone_mount_smoke_test() {
            let (_tmp, host_home, cage_home, vfs, _) = make_test_fs(true);
            fs::write(host_home.join("hello.txt"), b"from-host").unwrap();
            fs::create_dir_all(cage_home.join(".codex")).unwrap();
            fs::write(cage_home.join(".codex").join("auth.json"), b"{}").unwrap();

            let mp_dir = tempfile::tempdir().unwrap();
            let mut handle = FuseMountHandle::mount_standalone(FuseMountConfig {
                vfs,
                mountpoint: mp_dir.path().to_path_buf(),
                fs_name: "berth-vfs-test".to_string(),
                prefer_passthrough: true,
                worker_threads: 2,
            })
            .unwrap();

            assert_eq!(handle.mountpoint(), mp_dir.path());
            assert_eq!(
                fs::read_to_string(mp_dir.path().join("hello.txt")).unwrap(),
                "from-host"
            );
            assert_eq!(
                fs::read_to_string(mp_dir.path().join(".codex").join("auth.json")).unwrap(),
                "{}"
            );
            assert!(mp_dir.path().join(".metadata_never_index").exists());
            assert!(!mp_dir.path().join(".config").join("berth").exists());

            // Write, append, rename, RENAME_EXCHANGE, symlink roundtrip through FUSE.
            let f = mp_dir.path().join("created.txt");
            fs::write(&f, b"abc").unwrap();
            let mut app = OpenOptions::new().append(true).open(&f).unwrap();
            app.write_all(b"def").unwrap();
            drop(app);
            assert_eq!(fs::read_to_string(&f).unwrap(), "abcdef");

            // Atomic RENAME_EXCHANGE of two directories with cached children.
            let ex_a = mp_dir.path().join("ex_a");
            let ex_b = mp_dir.path().join("ex_b");
            fs::create_dir(&ex_a).unwrap();
            fs::create_dir(&ex_b).unwrap();
            fs::write(ex_a.join("child.txt"), b"FROM_A").unwrap();
            fs::write(ex_b.join("child.txt"), b"FROM_B").unwrap();
            assert_eq!(fs::read_to_string(ex_a.join("child.txt")).unwrap(), "FROM_A");
            assert_eq!(fs::read_to_string(ex_b.join("child.txt")).unwrap(), "FROM_B");
            rustix::fs::renameat_with(CWD, &ex_a, CWD, &ex_b, RustixRenameFlags::EXCHANGE).unwrap();
            assert_eq!(fs::read_to_string(ex_a.join("child.txt")).unwrap(), "FROM_B");
            assert_eq!(fs::read_to_string(ex_b.join("child.txt")).unwrap(), "FROM_A");
            fs::remove_dir_all(&ex_a).unwrap();
            fs::remove_dir_all(&ex_b).unwrap();

            let renamed = mp_dir.path().join("renamed.txt");
            fs::rename(&f, &renamed).unwrap();
            assert_eq!(fs::read_to_string(&renamed).unwrap(), "abcdef");

            // Truncate + chmod (setattr) + hardlink + unlink.
            OpenOptions::new()
                .write(true)
                .open(&renamed)
                .unwrap()
                .set_len(3)
                .unwrap();
            assert_eq!(fs::read_to_string(&renamed).unwrap(), "abc");
            let hardlinked = mp_dir.path().join("hardlinked.txt");
            fs::hard_link(&renamed, &hardlinked).unwrap();
            assert_eq!(fs::read_to_string(&hardlinked).unwrap(), "abc");
            fs::remove_file(&hardlinked).unwrap();

            // Directory create + remove.
            let sub = mp_dir.path().join("sub_dir");
            fs::create_dir(&sub).unwrap();
            assert!(sub.is_dir());
            fs::remove_dir(&sub).unwrap();

            // Symlink rewrite (virtual -> host on symlink, host -> virtual on readlink).
            let link_path = mp_dir.path().join("self_link");
            std::os::unix::fs::symlink("/home/dev/renamed.txt", &link_path).unwrap();
            assert_eq!(
                fs::read_link(&link_path).unwrap(),
                PathBuf::from("/home/dev/renamed.txt")
            );
            // Underlying host symlink points into real `host_home`.
            assert_eq!(
                fs::read_link(host_home.join("self_link")).unwrap(),
                host_home.join("renamed.txt")
            );

            // Cross-domain rename (HostRoot -> CageOverlay) MUST return EXDEV.
            let xdev_err = fs::rename(&renamed, mp_dir.path().join(".codex").join("moved.txt"))
                .unwrap_err();
            assert_eq!(xdev_err.raw_os_error(), Some(libc::EXDEV));

            eprintln!(
                "live FUSE smoke test: passthrough_active={}",
                handle.is_passthrough_active()
            );

            // Idempotent unmount.
            handle.unmount();
            handle.unmount();
        }

        #[test]
        #[ignore = "requires live Linux FUSE kernel mount (/dev/fuse)"]
        fn live_fuse_tier2_o_append_toggle_and_exchange_smoke_test() {
            let (_tmp, _host_home, _cage_home, vfs, _) = make_test_fs(false);
            let mp_dir = tempfile::tempdir().unwrap();
            let mut handle = FuseMountHandle::mount_standalone(FuseMountConfig {
                vfs,
                mountpoint: mp_dir.path().to_path_buf(),
                fs_name: "berth-vfs-tier2-test".to_string(),
                prefer_passthrough: false,
                worker_threads: 2,
            })
            .unwrap();

            let f = mp_dir.path().join("toggle.txt");
            fs::write(&f, b"abc").unwrap();
            let mut fh = OpenOptions::new()
                .read(true)
                .write(true)
                .append(true)
                .open(&f)
                .unwrap();
            fh.write_all(b"def").unwrap();

            // Clear O_APPEND dynamically and perform positional overwrite at offset 1.
            let cur_fl = rustix::fs::fcntl_getfl(&fh).unwrap();
            rustix::fs::fcntl_setfl(&fh, cur_fl - OFlags::APPEND).unwrap();
            fh.write_at(b"XY", 1).unwrap();

            // Unlink + replace while FD stays open, then re-enable O_APPEND.
            fs::remove_file(&f).unwrap();
            fs::write(&f, b"DECOY").unwrap();
            rustix::fs::fcntl_setfl(&fh, cur_fl | OFlags::APPEND).unwrap();
            fh.write_all(b"-TAIL").unwrap();

            let mut buf = [0u8; 32];
            let n = fh.read_at(&mut buf, 0).unwrap();
            assert_eq!(&buf[..n], b"aXYdef-TAIL");
            assert_eq!(fs::read_to_string(&f).unwrap(), "DECOY");
            drop(fh);

            handle.unmount();
        }
    }
}
