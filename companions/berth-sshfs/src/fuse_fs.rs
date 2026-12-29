//! Pure-Rust Linux `/dev/fuse` ABI v7.31+ low-level filesystem engine.
//!
//! Zero C `libfuse3` dependency: talks directly to `/dev/fuse` via `libc` on Linux
//! and abstracts device I/O behind [`FuseTransport`] for full end-to-end testing
//! in unprivileged CI environments.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use thiserror::Error;
use tokio::sync::{Semaphore, watch};
use tracing::{debug, trace, warn};

use crate::cache::{InFlightWriteBarrier, InodeTable};
use crate::fuse_wire::*;
use crate::notify_worker::{FuseNotifier, NotifyError};
use crate::sftp_client::SftpClient;
use crate::sftp_wire::{
    EXT_FSYNC, EXT_STATVFS, MAX_IO_CHUNK_BYTES, ReaddirPlusEntry, SSH_FXF_APPEND, SSH_FXF_CREAT,
    SSH_FXF_EXCL, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE, SftpAttrs, SftpHandle,
};

/// Default FUSE mount subtype (`fuse.sshfs`).
pub const FUSE_MOUNT_SUBTYPE: &str = "fuse.sshfs";

/// Default maximum concurrent FUSE requests dispatched in parallel.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 64;

/// Configuration for [`FuseFilesystem`].
#[derive(Debug, Clone)]
pub struct FuseFsConfig {
    pub read_only: bool,
    pub max_write: u32,
    pub max_readahead: u32,
    pub max_concurrent_requests: usize,
    pub entry_ttl: Duration,
    pub attr_ttl: Duration,
}

impl Default for FuseFsConfig {
    fn default() -> Self {
        Self {
            read_only: false,
            max_write: MAX_IO_CHUNK_BYTES as u32,
            max_readahead: MAX_IO_CHUNK_BYTES as u32,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            entry_ttl: Duration::from_secs(1),
            attr_ttl: Duration::from_secs(1),
        }
    }
}

/// Reason the FUSE request loop exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseExitReason {
    /// Clean unmount or `/sys/fs/fuse/connections/<id>/abort` (`ENODEV`/`ENOTCONN`/`ECONNABORTED`).
    Aborted { errno: i32 },
    /// Transport reached clean EOF.
    Eof,
    /// Graceful shutdown was requested.
    Shutdown,
    /// Kernel sent `FUSE_DESTROY`.
    Destroyed,
}

/// Errors produced by [`FuseTransport`].
#[derive(Debug, Error)]
pub enum FuseTransportError {
    #[error("FUSE connection aborted (errno {0})")]
    Aborted(i32),
    #[error("FUSE transport EOF")]
    Eof,
    #[error("transient FUSE transport error (errno {0})")]
    Retryable(i32),
    #[error("FUSE transport I/O error: {0}")]
    Io(#[from] io::Error),
}

impl FuseTransportError {
    /// Classifies a raw Linux `io::Error` from `/dev/fuse` read/write syscalls.
    #[must_use]
    pub fn from_io_err(err: io::Error) -> Self {
        match err.raw_os_error() {
            Some(code @ (libc::ENODEV | libc::ENOTCONN | libc::ECONNABORTED | libc::ESHUTDOWN)) => {
                Self::Aborted(code)
            }
            Some(code @ (libc::EINTR | libc::EAGAIN | libc::ENOENT)) => Self::Retryable(code),
            _ => Self::Io(err),
        }
    }
}

/// Abstract `/dev/fuse` packet device transport for both real Linux mounts and CI tests.
pub trait FuseTransport: Send + Sync + 'static {
    fn read_request(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, FuseTransportError>> + Send + '_>>;

    fn write_frame(
        &self,
        frame: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), FuseTransportError>> + Send + '_>>;
}

/// Adapts any [`FuseTransport`] into a [`FuseNotifier`] encoding genuine Linux `/dev/fuse`
/// unsolicited notification frames (`unique = 0, error = 2 / 3 / 6`).
pub struct TransportFuseNotifier<T: FuseTransport> {
    transport: Arc<T>,
}

impl<T: FuseTransport> TransportFuseNotifier<T> {
    #[must_use]
    pub fn new(transport: Arc<T>) -> Self {
        Self { transport }
    }
}

impl<T: FuseTransport> FuseNotifier for TransportFuseNotifier<T> {
    fn inval_inode(
        &self,
        ino: u64,
        off: i64,
        len: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
        let frame = encode_notify_inval_inode(ino, off, len);
        Box::pin(async move {
            match self.transport.write_frame(frame).await {
                Ok(()) | Err(FuseTransportError::Retryable(libc::ENOENT)) => Ok(()),
                Err(FuseTransportError::Aborted(code)) => Err(NotifyError::Aborted(code)),
                Err(FuseTransportError::Eof) => Err(NotifyError::Aborted(libc::ENODEV)),
                Err(FuseTransportError::Retryable(code)) => {
                    Err(NotifyError::Io(io::Error::from_raw_os_error(code)))
                }
                Err(FuseTransportError::Io(e)) => Err(NotifyError::Io(e)),
            }
        })
    }

    fn inval_entry(
        &self,
        parent: u64,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
        let frame = encode_notify_inval_entry(parent, name);
        Box::pin(async move {
            match self.transport.write_frame(frame).await {
                Ok(()) | Err(FuseTransportError::Retryable(libc::ENOENT)) => Ok(()),
                Err(FuseTransportError::Aborted(code)) => Err(NotifyError::Aborted(code)),
                Err(FuseTransportError::Eof) => Err(NotifyError::Aborted(libc::ENODEV)),
                Err(FuseTransportError::Retryable(code)) => {
                    Err(NotifyError::Io(io::Error::from_raw_os_error(code)))
                }
                Err(FuseTransportError::Io(e)) => Err(NotifyError::Io(e)),
            }
        })
    }

    fn notify_delete(
        &self,
        parent: u64,
        child: u64,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
        let frame = encode_notify_delete(parent, child, name);
        Box::pin(async move {
            match self.transport.write_frame(frame).await {
                Ok(()) | Err(FuseTransportError::Retryable(libc::ENOENT)) => Ok(()),
                Err(FuseTransportError::Aborted(code)) => Err(NotifyError::Aborted(code)),
                Err(FuseTransportError::Eof) => Err(NotifyError::Aborted(libc::ENODEV)),
                Err(FuseTransportError::Retryable(code)) => {
                    Err(NotifyError::Io(io::Error::from_raw_os_error(code)))
                }
                Err(FuseTransportError::Io(e)) => Err(NotifyError::Io(e)),
            }
        })
    }
}

/// Mount options used to attach `/dev/fuse` with subtype `fuse.sshfs`.
#[derive(Debug, Clone)]
pub struct LinuxMountOptions {
    pub fsname: String,
    pub read_only: bool,
    pub allow_other: bool,
    pub default_permissions: bool,
    pub uid: u32,
    pub gid: u32,
    pub max_read_buf: usize,
}

impl LinuxMountOptions {
    /// Formats the kernel `mount(2)` data string for `/dev/fuse`.
    #[must_use]
    pub fn format_mount_data(&self, fuse_fd: i32) -> String {
        let mut opts = format!(
            "fd={fuse_fd},rootmode=40000,user_id={},group_id={}",
            self.uid, self.gid
        );
        if self.allow_other {
            opts.push_str(",allow_other");
        }
        if self.default_permissions {
            opts.push_str(",default_permissions");
        }
        opts
    }

    /// Computes kernel `mount(2)` flags (`MS_NOSUID | MS_NODEV`, plus `MS_RDONLY` if read-only).
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn mount_flags(&self) -> libc::c_ulong {
        let mut flags: libc::c_ulong = (libc::MS_NOSUID | libc::MS_NODEV) as libc::c_ulong;
        if self.read_only {
            flags |= libc::MS_RDONLY as libc::c_ulong;
        }
        flags
    }
}

/// Real Linux `/dev/fuse` device handle backed by direct `mount(2)` (zero `libfuse3`).
#[cfg(target_os = "linux")]
pub struct LinuxFuseDevice {
    fd: Arc<std::os::fd::OwnedFd>,
    read_buf_size: usize,
}

#[cfg(target_os = "linux")]
impl LinuxFuseDevice {
    /// Opens `/dev/fuse` and mounts it onto `mountpoint` with filesystem type `fuse.sshfs`.
    pub fn mount(mountpoint: &Path, opts: &LinuxMountOptions) -> io::Result<Self> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let dev_path = CString::new("/dev/fuse")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `dev_path` is a valid NUL-terminated C string; return value is checked.
        let raw_fd = unsafe { libc::open(dev_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` was just opened by `libc::open` and is owned exclusively here.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let source = CString::new(opts.fsname.as_str())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let target = CString::new(mountpoint.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let fstype = CString::new(FUSE_MOUNT_SUBTYPE)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let data = CString::new(opts.format_mount_data(owned_fd.as_raw_fd()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let flags = opts.mount_flags();

        // SAFETY: All pointers are valid NUL-terminated C strings for the duration of `mount`.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                data.as_ptr().cast(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let read_buf_size = opts
            .max_read_buf
            .max(MAX_IO_CHUNK_BYTES + 64 * 1024)
            .max(FUSE_MIN_READ_BUFFER);
        Ok(Self {
            fd: Arc::new(owned_fd),
            read_buf_size,
        })
    }

    /// Attempts a lazy unmount (`MNT_DETACH`) of `mountpoint` during graceful teardown.
    pub fn detach_unmount(mountpoint: &Path) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(target) = CString::new(mountpoint.as_os_str().as_bytes()) {
            // SAFETY: `target` is a valid NUL-terminated C string.
            let _ = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        }
    }
}

#[cfg(target_os = "linux")]
impl FuseTransport for LinuxFuseDevice {
    fn read_request(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, FuseTransportError>> + Send + '_>> {
        let fd = Arc::clone(&self.fd);
        let buf_len = self.read_buf_size;
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                use std::os::fd::AsRawFd;
                let mut buf = vec![0u8; buf_len];
                // SAFETY: `buf` is valid writable memory of `buf_len` bytes and `fd` is owned.
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf_len) };
                if n < 0 {
                    return Err(FuseTransportError::from_io_err(io::Error::last_os_error()));
                }
                if n == 0 {
                    return Err(FuseTransportError::Eof);
                }
                buf.truncate(n as usize);
                Ok(Bytes::from(buf))
            })
            .await
            .map_err(|e| FuseTransportError::Io(io::Error::other(e.to_string())))?
        })
    }

    fn write_frame(
        &self,
        frame: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), FuseTransportError>> + Send + '_>> {
        let fd = Arc::clone(&self.fd);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                use std::os::fd::AsRawFd;
                // SAFETY: `frame` slice is valid readable memory for `frame.len()` bytes.
                let n = unsafe { libc::write(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
                if n < 0 {
                    return Err(FuseTransportError::from_io_err(io::Error::last_os_error()));
                }
                if (n as usize) != frame.len() {
                    return Err(FuseTransportError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("short /dev/fuse write: expected {}, wrote {n}", frame.len()),
                    )));
                }
                Ok(())
            })
            .await
            .map_err(|e| FuseTransportError::Io(io::Error::other(e.to_string())))?
        })
    }
}

#[derive(Debug, Clone)]
struct OpenFile {
    ino: u64,
    handle: SftpHandle,
}

#[derive(Debug, Clone)]
enum DirEntryKind {
    Dot,
    DotDot,
    Child(ReaddirPlusEntry),
}

#[derive(Debug, Clone)]
struct OpenDir {
    parent_ino: u64,
    entries: Arc<[DirEntryKind]>,
}

/// Low-level Linux FUSE filesystem backed by [`SftpClient`] and [`InodeTable`].
pub struct FuseFilesystem {
    sftp: SftpClient,
    cache: Arc<InodeTable>,
    write_barrier: Arc<InFlightWriteBarrier>,
    config: FuseFsConfig,
    next_fh: AtomicU64,
    negotiated_minor: AtomicU32,
    destroyed: AtomicBool,
    open_files: Mutex<HashMap<u64, OpenFile>>,
    open_dirs: Mutex<HashMap<u64, OpenDir>>,
}

impl FuseFilesystem {
    #[must_use]
    pub fn new(
        sftp: SftpClient,
        cache: Arc<InodeTable>,
        write_barrier: Arc<InFlightWriteBarrier>,
        config: FuseFsConfig,
    ) -> Self {
        Self {
            sftp,
            cache,
            write_barrier,
            config,
            next_fh: AtomicU64::new(1),
            negotiated_minor: AtomicU32::new(FUSE_KERNEL_MINOR_VERSION),
            destroyed: AtomicBool::new(false),
            open_files: Mutex::new(HashMap::new()),
            open_dirs: Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn cache(&self) -> &Arc<InodeTable> {
        &self.cache
    }

    #[must_use]
    pub fn write_barrier(&self) -> &Arc<InFlightWriteBarrier> {
        &self.write_barrier
    }

    #[must_use]
    pub fn is_destroyed(&self) -> bool {
        self.destroyed.load(Ordering::Acquire)
    }

    /// Runs the concurrent FUSE request dispatch loop over `transport` until aborted,
    /// destroyed, EOF, or `shutdown_rx` becomes `true`.
    pub async fn serve<T: FuseTransport>(
        self: Arc<Self>,
        transport: Arc<T>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<FuseExitReason, FuseTransportError> {
        let sem = Arc::new(Semaphore::new(self.config.max_concurrent_requests.max(1)));
        let mut active_tasks = tokio::task::JoinSet::new();

        let exit_reason = loop {
            if self.is_destroyed() {
                break FuseExitReason::Destroyed;
            }

            let raw_req = tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break FuseExitReason::Shutdown;
                    }
                    continue;
                }
                req = transport.read_request() => req,
            };

            let frame = match raw_req {
                Ok(frame) => frame,
                Err(FuseTransportError::Retryable(errno)) => {
                    trace!(errno, "retrying transient /dev/fuse read");
                    continue;
                }
                Err(FuseTransportError::Aborted(errno)) => {
                    debug!(errno, "FUSE connection aborted cleanly");
                    break FuseExitReason::Aborted { errno };
                }
                Err(FuseTransportError::Eof) => {
                    debug!("FUSE transport EOF");
                    break FuseExitReason::Eof;
                }
                Err(other) => return Err(other),
            };

            // Reap finished background handlers without blocking.
            while active_tasks.try_join_next().is_some() {}

            let permit = match Arc::clone(&sem).acquire_owned().await {
                Ok(p) => p,
                Err(_) => break FuseExitReason::Shutdown,
            };
            let fs = Arc::clone(&self);
            let tx = Arc::clone(&transport);

            // Handle FUSE_INIT and FUSE_DESTROY synchronously before dispatching subsequent ops.
            let opcode = if frame.len() >= 8 {
                u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]])
            } else {
                0
            };

            if opcode == FUSE_INIT || opcode == FUSE_DESTROY {
                drop(permit);
                if let Some(reply) = fs.handle_raw_request(&frame).await {
                    match tx.write_frame(reply).await {
                        Ok(()) | Err(FuseTransportError::Retryable(_)) => {}
                        Err(FuseTransportError::Aborted(errno)) => {
                            break FuseExitReason::Aborted { errno };
                        }
                        Err(FuseTransportError::Eof) => break FuseExitReason::Eof,
                        Err(e) => return Err(e),
                    }
                }
                if opcode == FUSE_DESTROY {
                    break FuseExitReason::Destroyed;
                }
                continue;
            }

            active_tasks.spawn(async move {
                let _permit = permit;
                if let Some(reply) = fs.handle_raw_request(&frame).await
                    && let Err(e) = tx.write_frame(reply).await
                {
                    match e {
                        FuseTransportError::Aborted(_)
                        | FuseTransportError::Eof
                        | FuseTransportError::Retryable(libc::ENOENT) => {
                            trace!(error = %e, "ignoring reply write failure on aborted/cancelled request");
                        }
                        other => {
                            warn!(error = %other, "FUSE reply write failed");
                        }
                    }
                }
            });
        };

        // Drain bounded in-flight handlers briefly before exiting.
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while active_tasks.join_next().await.is_some() {}
        })
        .await;
        active_tasks.abort_all();

        Ok(exit_reason)
    }

    /// Dispatches a single raw `/dev/fuse` request packet and returns the encoded reply frame
    /// (or `None` for no-reply opcodes like `FUSE_FORGET` / `FUSE_BATCH_FORGET` / `FUSE_INTERRUPT`).
    pub async fn handle_raw_request(&self, frame: &[u8]) -> Option<Bytes> {
        let mut cur = frame;
        let hdr = match FuseInHeader::decode(&mut cur) {
            Ok(h) => h,
            Err(e) => {
                warn!(error = %e, "ignoring malformed FUSE request header");
                return None;
            }
        };

        let expected_len = hdr.len as usize;
        if expected_len > frame.len() || expected_len < FUSE_IN_HEADER_SIZE {
            warn!(
                header_len = expected_len,
                actual = frame.len(),
                opcode = hdr.opcode,
                "truncated FUSE request frame"
            );
            return Some(encode_reply_error(hdr.unique, libc::EIO));
        }
        let body = &frame[FUSE_IN_HEADER_SIZE..expected_len];

        match hdr.opcode {
            FUSE_FORGET => {
                let mut b = body;
                if let Ok(req) = FuseForgetIn::decode(&mut b) {
                    self.cache.forget(hdr.nodeid, req.nlookup);
                }
                None
            }
            FUSE_BATCH_FORGET => {
                let mut b = body;
                if let Ok(req) = FuseBatchForgetIn::decode(&mut b) {
                    for item in req.items {
                        self.cache.forget(item.nodeid, item.nlookup);
                    }
                }
                None
            }
            FUSE_INTERRUPT => None,
            _ => match self.dispatch(hdr, body).await {
                Ok(payload) => Some(encode_reply_ok(hdr.unique, &payload)),
                Err(errno) => Some(encode_reply_error(hdr.unique, errno)),
            },
        }
    }

    async fn dispatch(&self, hdr: FuseInHeader, body: &[u8]) -> Result<Vec<u8>, i32> {
        match hdr.opcode {
            FUSE_INIT => self.op_init(body),
            FUSE_DESTROY => self.op_destroy().await,
            FUSE_LOOKUP => self.op_lookup(hdr.nodeid, body).await,
            FUSE_GETATTR => self.op_getattr(hdr.nodeid, body).await,
            FUSE_SETATTR => self.op_setattr(hdr.nodeid, body).await,
            FUSE_READLINK => self.op_readlink(hdr.nodeid).await,
            FUSE_SYMLINK => self.op_symlink(hdr.nodeid, body).await,
            FUSE_MKNOD => self.op_mknod(hdr.nodeid, body).await,
            FUSE_MKDIR => self.op_mkdir(hdr.nodeid, body).await,
            FUSE_UNLINK => self.op_unlink(hdr.nodeid, body).await,
            FUSE_RMDIR => self.op_rmdir(hdr.nodeid, body).await,
            FUSE_RENAME => self.op_rename(hdr.nodeid, body, false).await,
            FUSE_RENAME2 => self.op_rename(hdr.nodeid, body, true).await,
            FUSE_LINK => self.op_link(hdr.nodeid, body).await,
            FUSE_OPEN => self.op_open(hdr.nodeid, body).await,
            FUSE_CREATE => self.op_create(hdr.nodeid, body).await,
            FUSE_READ => self.op_read(body).await,
            FUSE_WRITE => self.op_write(hdr.nodeid, body).await,
            FUSE_FLUSH => self.op_flush(body).await,
            FUSE_FSYNC => self.op_fsync(body).await,
            FUSE_RELEASE => self.op_release(body).await,
            FUSE_OPENDIR => self.op_opendir(hdr.nodeid).await,
            FUSE_READDIR => self.op_readdir(hdr.nodeid, body, false),
            FUSE_READDIRPLUS => self.op_readdir(hdr.nodeid, body, true),
            FUSE_RELEASEDIR => self.op_releasedir(body),
            FUSE_FSYNCDIR => Ok(Vec::new()),
            FUSE_STATFS => self.op_statfs(hdr.nodeid).await,
            FUSE_ACCESS => self.op_access(hdr.nodeid, body),
            FUSE_GETXATTR | FUSE_LISTXATTR | FUSE_SETXATTR | FUSE_REMOVEXATTR | FUSE_FALLOCATE
            | FUSE_LSEEK | FUSE_SYNCFS => Err(libc::ENOSYS),
            _ => Err(libc::ENOSYS),
        }
    }

    fn op_init(&self, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseInitIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        if req.major != FUSE_KERNEL_VERSION {
            return Err(libc::EPROTO);
        }
        let minor = req.minor.min(FUSE_KERNEL_MINOR_VERSION);
        self.negotiated_minor.store(minor, Ordering::Release);

        // Explicitly exclude FUSE_WRITEBACK_CACHE to preserve strict write-through semantics.
        let desired_flags = FUSE_ASYNC_READ
            | FUSE_ATOMIC_O_TRUNC
            | FUSE_BIG_WRITES
            | FUSE_AUTO_INVAL_DATA
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_PARALLEL_DIROPS
            | FUSE_ABORT_ERROR
            | FUSE_MAX_PAGES;
        let flags = req.flags & desired_flags;
        let max_write = self.config.max_write.clamp(4096, MAX_IO_CHUNK_BYTES as u32);
        let max_readahead = req.max_readahead.min(self.config.max_readahead);
        let max_pages = (max_write as usize).div_ceil(4096).min(256) as u16;

        let init_out = FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor,
            max_readahead,
            flags,
            max_background: 64,
            congestion_threshold: 48,
            max_write,
            time_gran: 1,
            max_pages,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
        };
        let mut out = BytesMut::with_capacity(FUSE_INIT_OUT_SIZE);
        init_out.encode(&mut out);
        Ok(out.to_vec())
    }

    async fn op_destroy(&self) -> Result<Vec<u8>, i32> {
        self.destroyed.store(true, Ordering::Release);
        let handles: Vec<SftpHandle> = self
            .open_files
            .lock()
            .map(|mut m| m.drain().map(|(_, f)| f.handle).collect())
            .unwrap_or_default();
        if let Ok(mut dirs) = self.open_dirs.lock() {
            dirs.clear();
        }
        for handle in handles {
            let _ = self.sftp.close(&handle).await;
        }
        Ok(Vec::new())
    }

    async fn op_lookup(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_child_rel, child_remote) = self.cache.resolve_child(parent_ino, &name)?;
        let attrs = self
            .sftp
            .lstat(&child_remote)
            .await
            .map_err(|e| e.to_errno())?;
        let snap = self
            .cache
            .lookup_or_insert(parent_ino, &name, &attrs, true)?;
        Ok(self.encode_entry_out(snap.ino, snap.generation, snap.attr))
    }

    async fn op_getattr(&self, ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseGetattrIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        if let Some(cached) = self.cache.get_cached_attr(ino) {
            return Ok(self.encode_attr_out(cached));
        }

        let sftp_attrs = if (req.getattr_flags & FUSE_GETATTR_FH) != 0 {
            let maybe_handle = self
                .open_files
                .lock()
                .ok()
                .and_then(|m| m.get(&req.fh).map(|f| f.handle.clone()));
            if let Some(handle) = maybe_handle {
                self.sftp.fstat(&handle).await.map_err(|e| e.to_errno())?
            } else {
                let path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
                self.sftp.lstat(&path).await.map_err(|e| e.to_errno())?
            }
        } else {
            let path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
            self.sftp.lstat(&path).await.map_err(|e| e.to_errno())?
        };

        let attr = self
            .cache
            .update_attr(ino, &sftp_attrs)
            .ok_or(libc::ENOENT)?;
        Ok(self.encode_attr_out(attr))
    }

    async fn op_setattr(&self, ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let req = FuseSetattrIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let cache_cfg = self.cache.config();
        let want_uid = (req.valid & FATTR_UID) != 0;
        let want_gid = (req.valid & FATTR_GID) != 0;

        let forward_uid = if want_uid {
            if let Some(fuid) = cache_cfg.force_uid {
                if req.uid != fuid {
                    return Err(libc::EPERM);
                }
                false
            } else {
                true
            }
        } else {
            false
        };

        let forward_gid = if want_gid {
            if let Some(fgid) = cache_cfg.force_gid {
                if req.gid != fgid {
                    return Err(libc::EPERM);
                }
                false
            } else {
                true
            }
        } else {
            false
        };

        let handle = if (req.valid & FATTR_FH) != 0 {
            self.open_files
                .lock()
                .ok()
                .and_then(|m| m.get(&req.fh).map(|f| f.handle.clone()))
        } else {
            None
        };

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        let mut attrs = SftpAttrs::default();
        if (req.valid & FATTR_SIZE) != 0 {
            attrs.size = Some(req.size);
        }
        if (req.valid & FATTR_MODE) != 0 {
            attrs.permissions = Some(req.mode);
        }
        if forward_uid || forward_gid {
            // SFTP v3 sends uid and gid together under SSH_FILEXFER_ATTR_UIDGID.
            // When one side is forced and the other is forwarded, read the true remote
            // attributes so we do not write the squashed id back to the server.
            let need_remote_for_forced_peer = (forward_uid && cache_cfg.force_gid.is_some())
                || (forward_gid && cache_cfg.force_uid.is_some());
            let remote_for_peer = if need_remote_for_forced_peer {
                Some(if let Some(ref h) = handle {
                    self.sftp.fstat(h).await.map_err(|e| e.to_errno())?
                } else {
                    let path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
                    self.sftp.lstat(&path).await.map_err(|e| e.to_errno())?
                })
            } else {
                None
            };
            let existing = if remote_for_peer.is_none() {
                self.cache.get_cached_attr(ino)
            } else {
                None
            };
            attrs.uid = Some(if forward_uid {
                req.uid
            } else if let Some(ref remote) = remote_for_peer {
                remote.uid.ok_or(libc::EOPNOTSUPP)?
            } else {
                existing.map_or(cache_cfg.default_uid, |a| a.uid)
            });
            attrs.gid = Some(if forward_gid {
                req.gid
            } else if let Some(ref remote) = remote_for_peer {
                remote.gid.ok_or(libc::EOPNOTSUPP)?
            } else {
                existing.map_or(cache_cfg.default_gid, |a| a.gid)
            });
        }
        if (req.valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW)) != 0 {
            let existing = self.cache.get_cached_attr(ino);
            let atime = if (req.valid & FATTR_ATIME_NOW) != 0 {
                now_secs
            } else if (req.valid & FATTR_ATIME) != 0 {
                req.atime as u32
            } else {
                existing.map_or(now_secs, |a| a.atime as u32)
            };
            let mtime = if (req.valid & FATTR_MTIME_NOW) != 0 {
                now_secs
            } else if (req.valid & FATTR_MTIME) != 0 {
                req.mtime as u32
            } else {
                existing.map_or(now_secs, |a| a.mtime as u32)
            };
            attrs.atime = Some(atime);
            attrs.mtime = Some(mtime);
        }

        if attrs.flags() != 0 {
            let mut guard = self.write_barrier.begin_write();
            if let Some(ref h) = handle {
                self.sftp
                    .fsetstat(h, attrs)
                    .await
                    .map_err(|e| e.to_errno())?;
            } else {
                let path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
                self.sftp
                    .setstat(&path, attrs)
                    .await
                    .map_err(|e| e.to_errno())?;
            }
            guard.mark_committed();
        }

        let fresh = if let Some(ref h) = handle {
            self.sftp.fstat(h).await.map_err(|e| e.to_errno())?
        } else {
            let path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
            self.sftp.lstat(&path).await.map_err(|e| e.to_errno())?
        };
        let fuse_attr = self.cache.update_attr(ino, &fresh).ok_or(libc::ENOENT)?;
        Ok(self.encode_attr_out(fuse_attr))
    }

    async fn op_readlink(&self, ino: u64) -> Result<Vec<u8>, i32> {
        let path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
        let target = self.sftp.readlink(&path).await.map_err(|e| e.to_errno())?;
        Ok(target.into_bytes())
    }

    async fn op_symlink(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let target = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_child_rel, link_remote) = self.cache.resolve_child(parent_ino, &name)?;

        let mut guard = self.write_barrier.begin_write();
        self.sftp
            .symlink(&link_remote, &target)
            .await
            .map_err(|e| e.to_errno())?;
        guard.mark_committed();
        drop(guard);

        self.cache.invalidate_dir(parent_ino);
        let attrs = self
            .sftp
            .lstat(&link_remote)
            .await
            .map_err(|e| e.to_errno())?;
        let snap = self
            .cache
            .lookup_or_insert(parent_ino, &name, &attrs, true)?;
        Ok(self.encode_entry_out(snap.ino, snap.generation, snap.attr))
    }

    async fn op_mkdir(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let req = FuseMkdirIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_child_rel, child_remote) = self.cache.resolve_child(parent_ino, &name)?;

        const POSIX_S_IFDIR: u32 = 0o040_000;
        let attrs = SftpAttrs {
            permissions: Some(POSIX_S_IFDIR | ((req.mode & !req.umask) & 0o7777)),
            ..SftpAttrs::default()
        };

        let mut guard = self.write_barrier.begin_write();
        self.sftp
            .mkdir(&child_remote, attrs)
            .await
            .map_err(|e| e.to_errno())?;
        guard.mark_committed();
        drop(guard);

        self.cache.invalidate_dir(parent_ino);
        let fresh = self
            .sftp
            .lstat(&child_remote)
            .await
            .map_err(|e| e.to_errno())?;
        let snap = self
            .cache
            .lookup_or_insert(parent_ino, &name, &fresh, true)?;
        Ok(self.encode_entry_out(snap.ino, snap.generation, snap.attr))
    }

    async fn op_mknod(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let req = FuseMknodIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        const POSIX_S_IFMT: u32 = 0o170_000;
        const POSIX_S_IFREG: u32 = 0o100_000;
        let ftype = req.mode & POSIX_S_IFMT;
        if ftype != 0 && ftype != POSIX_S_IFREG {
            return Err(libc::EOPNOTSUPP);
        }
        let (_child_rel, child_remote) = self.cache.resolve_child(parent_ino, &name)?;
        let attrs = SftpAttrs {
            permissions: Some(POSIX_S_IFREG | ((req.mode & !req.umask) & 0o7777)),
            ..SftpAttrs::default()
        };

        let mut guard = self.write_barrier.begin_write();
        let handle = self
            .sftp
            .open(
                &child_remote,
                SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL,
                attrs,
            )
            .await
            .map_err(|e| e.to_errno())?;
        let _ = self.sftp.close(&handle).await;
        guard.mark_committed();
        drop(guard);

        self.cache.invalidate_dir(parent_ino);
        let fresh = self
            .sftp
            .lstat(&child_remote)
            .await
            .map_err(|e| e.to_errno())?;
        let snap = self
            .cache
            .lookup_or_insert(parent_ino, &name, &fresh, true)?;
        Ok(self.encode_entry_out(snap.ino, snap.generation, snap.attr))
    }

    async fn op_unlink(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_child_rel, child_remote) = self.cache.resolve_child(parent_ino, &name)?;

        let mut guard = self.write_barrier.begin_write();
        self.sftp
            .remove(&child_remote)
            .await
            .map_err(|e| e.to_errno())?;
        guard.mark_committed();
        drop(guard);

        self.cache.record_unlink(parent_ino, &name);
        Ok(Vec::new())
    }

    async fn op_rmdir(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_child_rel, child_remote) = self.cache.resolve_child(parent_ino, &name)?;

        let mut guard = self.write_barrier.begin_write();
        self.sftp
            .rmdir(&child_remote)
            .await
            .map_err(|e| e.to_errno())?;
        guard.mark_committed();
        drop(guard);

        self.cache.record_unlink(parent_ino, &name);
        Ok(Vec::new())
    }

    async fn op_rename(
        &self,
        old_parent: u64,
        mut body: &[u8],
        is_rename2: bool,
    ) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let (new_parent, flags) = if is_rename2 {
            let req = FuseRename2In::decode(&mut body).map_err(|_| libc::EINVAL)?;
            (req.newdir, req.flags)
        } else {
            let req = FuseRenameIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
            (req.newdir, 0)
        };
        if (flags & !RENAME_NOREPLACE) != 0 {
            return Err(libc::EOPNOTSUPP);
        }

        let old_name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let new_name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_, old_remote) = self.cache.resolve_child(old_parent, &old_name)?;
        let (_, new_remote) = self.cache.resolve_child(new_parent, &new_name)?;

        let mut guard = self.write_barrier.begin_write();
        if (flags & RENAME_NOREPLACE) != 0 {
            // Standard SFTP v3 SSH_FXP_RENAME is atomic no-replace on the server (no stat TOCTOU).
            self.sftp
                .rename(&old_remote, &new_remote)
                .await
                .map_err(|e| e.to_errno())?;
        } else {
            self.sftp
                .posix_rename(&old_remote, &new_remote)
                .await
                .map_err(|e| e.to_errno())?;
        }
        guard.mark_committed();
        drop(guard);

        self.cache
            .record_rename(old_parent, &old_name, new_parent, &new_name)?;
        Ok(Vec::new())
    }

    async fn op_link(&self, new_parent: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let req = FuseLinkIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let new_name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let old_remote = self.cache.remote_path(req.oldnodeid).ok_or(libc::ENOENT)?;
        let (_, new_remote) = self.cache.resolve_child(new_parent, &new_name)?;

        let mut guard = self.write_barrier.begin_write();
        self.sftp
            .hardlink(&old_remote, &new_remote)
            .await
            .map_err(|e| e.to_errno())?;
        guard.mark_committed();
        drop(guard);

        let fresh = self
            .sftp
            .lstat(&new_remote)
            .await
            .map_err(|e| e.to_errno())?;
        let snap = self
            .cache
            .record_hardlink(req.oldnodeid, new_parent, &new_name, &fresh)?;
        Ok(self.encode_entry_out(snap.ino, snap.generation, snap.attr))
    }

    async fn op_open(&self, ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseOpenIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let flags = req.flags as i32;
        let pflags = posix_open_flags_to_sftp(flags);

        if self.config.read_only
            && (pflags & (SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC | SSH_FXF_APPEND)) != 0
        {
            return Err(libc::EROFS);
        }

        let remote_path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
        let handle = if (pflags & SSH_FXF_TRUNC) != 0 {
            let mut guard = self.write_barrier.begin_write();
            let h = self
                .sftp
                .open(&remote_path, pflags, SftpAttrs::default())
                .await
                .map_err(|e| e.to_errno())?;
            guard.mark_committed();
            self.cache.invalidate_attr(ino);
            h
        } else {
            self.sftp
                .open(&remote_path, pflags, SftpAttrs::default())
                .await
                .map_err(|e| e.to_errno())?
        };

        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.open_files.lock() {
            map.insert(fh, OpenFile { ino, handle });
        }

        let open_flags = if (pflags & SSH_FXF_TRUNC) == 0 && (pflags & SSH_FXF_WRITE) == 0 {
            FOPEN_KEEP_CACHE
        } else {
            0
        };
        let mut out = BytesMut::with_capacity(FUSE_OPEN_OUT_SIZE);
        FuseOpenOut {
            fh,
            open_flags,
            backing_id: 0,
        }
        .encode(&mut out);
        Ok(out.to_vec())
    }

    async fn op_create(&self, parent_ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let req = FuseCreateIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let name = decode_cstr(&mut body).map_err(|_| libc::EINVAL)?;
        let (_child_rel, child_remote) = self.cache.resolve_child(parent_ino, &name)?;

        const POSIX_S_IFREG: u32 = 0o100_000;
        let pflags = posix_open_flags_to_sftp(req.flags as i32) | SSH_FXF_CREAT;
        let attrs = SftpAttrs {
            permissions: Some(POSIX_S_IFREG | ((req.mode & !req.umask) & 0o7777)),
            ..SftpAttrs::default()
        };

        let mut guard = self.write_barrier.begin_write();
        let handle = self
            .sftp
            .open(&child_remote, pflags, attrs)
            .await
            .map_err(|e| e.to_errno())?;
        guard.mark_committed();
        drop(guard);

        self.cache.invalidate_dir(parent_ino);
        let fresh = match self.sftp.fstat(&handle).await {
            Ok(a) => a,
            Err(_) => self
                .sftp
                .lstat(&child_remote)
                .await
                .map_err(|e| e.to_errno())?,
        };
        let snap = self
            .cache
            .lookup_or_insert(parent_ino, &name, &fresh, true)?;
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.open_files.lock() {
            map.insert(
                fh,
                OpenFile {
                    ino: snap.ino,
                    handle,
                },
            );
        }

        let mut out = BytesMut::with_capacity(FUSE_ENTRY_OUT_SIZE + FUSE_OPEN_OUT_SIZE);
        self.make_entry_out(snap.ino, snap.generation, snap.attr)
            .encode(&mut out);
        FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        }
        .encode(&mut out);
        Ok(out.to_vec())
    }

    async fn op_read(&self, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseReadIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let handle = self
            .open_files
            .lock()
            .ok()
            .and_then(|m| m.get(&req.fh).map(|f| f.handle.clone()))
            .ok_or(libc::EBADF)?;
        self.sftp
            .read_range_pipelined(&handle, req.offset, req.size as usize)
            .await
            .map_err(|e| e.to_errno())
    }

    async fn op_write(&self, ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        if self.config.read_only {
            return Err(libc::EROFS);
        }
        let req = FuseWriteIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let write_len = req.size as usize;
        if body.len() < write_len {
            return Err(libc::EINVAL);
        }
        let data = Bytes::copy_from_slice(&body[..write_len]);
        let handle = self
            .open_files
            .lock()
            .ok()
            .and_then(|m| m.get(&req.fh).map(|f| f.handle.clone()))
            .ok_or(libc::EBADF)?;

        // Write-through: hold WriteGuard until remote SFTP commits ALL chunks.
        let mut guard = self.write_barrier.begin_write();
        let write_res = self
            .sftp
            .write_all_pipelined(&handle, req.offset, data)
            .await;
        let written = match write_res {
            Ok(n) if n == write_len => {
                guard.mark_committed();
                drop(guard);
                self.cache.invalidate_attr(ino);
                n
            }
            Ok(_) => {
                drop(guard);
                self.cache.invalidate_attr(ino);
                return Err(libc::EIO);
            }
            Err(e) => {
                drop(guard);
                self.cache.invalidate_attr(ino);
                return Err(e.to_errno());
            }
        };

        let mut out = BytesMut::with_capacity(FUSE_WRITE_OUT_SIZE);
        FuseWriteOut {
            size: written as u32,
            padding: 0,
        }
        .encode(&mut out);
        Ok(out.to_vec())
    }

    async fn op_flush(&self, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let _req = FuseFlushIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        // All writes are write-through; wait for any concurrent writes to commit.
        self.write_barrier.wait_drained().await;
        Ok(Vec::new())
    }

    async fn op_fsync(&self, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseFsyncIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let handle = self
            .open_files
            .lock()
            .ok()
            .and_then(|m| m.get(&req.fh).map(|f| f.handle.clone()))
            .ok_or(libc::EBADF)?;
        if self.sftp.supports_extension(EXT_FSYNC) {
            let mut guard = self.write_barrier.begin_write();
            self.sftp.fsync(&handle).await.map_err(|e| e.to_errno())?;
            guard.mark_committed();
        }
        Ok(Vec::new())
    }

    async fn op_release(&self, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseReleaseIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let removed = self
            .open_files
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&req.fh));
        if let Some(open) = removed {
            let _ = self.sftp.close(&open.handle).await;
            let _ = open.ino;
        }
        Ok(Vec::new())
    }

    async fn op_opendir(&self, ino: u64) -> Result<Vec<u8>, i32> {
        let remote_path = self.cache.remote_path(ino).ok_or(libc::ENOENT)?;
        let raw_entries = if let Some(cached) = self.cache.get_cached_dir(ino) {
            cached
        } else {
            let fetched = self
                .sftp
                .readdirplus(&remote_path)
                .await
                .map_err(|e| e.to_errno())?;
            self.cache.put_cached_dir(ino, fetched.clone());
            fetched
        };

        let mut entries = Vec::with_capacity(raw_entries.len() + 2);
        entries.push(DirEntryKind::Dot);
        entries.push(DirEntryKind::DotDot);
        for item in raw_entries {
            if item.filename == "." || item.filename == ".." {
                continue;
            }
            entries.push(DirEntryKind::Child(item));
        }

        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.open_dirs.lock() {
            map.insert(
                fh,
                OpenDir {
                    parent_ino: ino,
                    entries: Arc::from(entries),
                },
            );
        }

        let mut out = BytesMut::with_capacity(FUSE_OPEN_OUT_SIZE);
        FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        }
        .encode(&mut out);
        Ok(out.to_vec())
    }

    fn op_readdir(&self, dir_ino: u64, mut body: &[u8], plus: bool) -> Result<Vec<u8>, i32> {
        let req = FuseReadIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        let snapshot = self
            .open_dirs
            .lock()
            .ok()
            .and_then(|m| m.get(&req.fh).cloned())
            .ok_or(libc::EBADF)?;

        let max_size = req.size as usize;
        let mut out = BytesMut::with_capacity(max_size.min(65536));
        let start = req.offset as usize;
        const POSIX_S_IFDIR: u32 = 0o040_000;
        let dir_type = (POSIX_S_IFDIR >> 12) & 0xf;

        for (idx, entry) in snapshot.entries.iter().enumerate().skip(start) {
            let next_off = (idx + 1) as u64;
            match entry {
                DirEntryKind::Dot => {
                    if plus {
                        let zero_entry = self.make_entry_out(0, 0, FuseAttr::default());
                        if !append_direntplus(
                            &mut out,
                            max_size,
                            &zero_entry,
                            dir_ino,
                            next_off,
                            dir_type,
                            ".",
                        ) {
                            break;
                        }
                    } else if !append_dirent(&mut out, max_size, dir_ino, next_off, dir_type, ".") {
                        break;
                    }
                }
                DirEntryKind::DotDot => {
                    let parent = self.parent_ino_of(snapshot.parent_ino);
                    if plus {
                        let zero_entry = self.make_entry_out(0, 0, FuseAttr::default());
                        if !append_direntplus(
                            &mut out,
                            max_size,
                            &zero_entry,
                            parent,
                            next_off,
                            dir_type,
                            "..",
                        ) {
                            break;
                        }
                    } else if !append_dirent(&mut out, max_size, parent, next_off, dir_type, "..") {
                        break;
                    }
                }
                DirEntryKind::Child(child) => {
                    if plus {
                        // Only increment nlookup when the record actually fits into the output buffer!
                        let needed =
                            fuse_rec_align(FUSE_DIRENTPLUS_HEADER_SIZE + child.filename.len());
                        if out.len() + needed > max_size {
                            break;
                        }
                        let snap = match self.cache.lookup_or_insert(
                            dir_ino,
                            &child.filename,
                            &child.attrs,
                            true,
                        ) {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let entry_out = self.make_entry_out(snap.ino, snap.generation, snap.attr);
                        let fitted = append_direntplus(
                            &mut out,
                            max_size,
                            &entry_out,
                            snap.ino,
                            next_off,
                            snap.attr.dirent_type(),
                            &child.filename,
                        );
                        debug_assert!(fitted);
                    } else {
                        let snap = match self.cache.lookup_or_insert(
                            dir_ino,
                            &child.filename,
                            &child.attrs,
                            false,
                        ) {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        if !append_dirent(
                            &mut out,
                            max_size,
                            snap.ino,
                            next_off,
                            snap.attr.dirent_type(),
                            &child.filename,
                        ) {
                            break;
                        }
                    }
                }
            }
        }

        Ok(out.to_vec())
    }

    fn op_releasedir(&self, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseReleaseIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        if let Ok(mut map) = self.open_dirs.lock() {
            map.remove(&req.fh);
        }
        Ok(Vec::new())
    }

    async fn op_statfs(&self, ino: u64) -> Result<Vec<u8>, i32> {
        let remote_path = self
            .cache
            .remote_path(ino)
            .unwrap_or_else(|| self.cache.remote_root().to_owned());
        let st = if self.sftp.supports_extension(EXT_STATVFS) {
            match self.sftp.statvfs(&remote_path).await {
                Ok(info) => FuseKstatfs::from_statvfs(&info),
                Err(_) => FuseKstatfs::synthetic_default(),
            }
        } else {
            FuseKstatfs::synthetic_default()
        };
        let mut out = BytesMut::with_capacity(FUSE_STATFS_OUT_SIZE);
        st.encode(&mut out);
        Ok(out.to_vec())
    }

    fn op_access(&self, ino: u64, mut body: &[u8]) -> Result<Vec<u8>, i32> {
        let req = FuseAccessIn::decode(&mut body).map_err(|_| libc::EINVAL)?;
        if self.cache.rel_path(ino).is_none() {
            return Err(libc::ENOENT);
        }
        if self.config.read_only && (req.mask & (libc::W_OK as u32)) != 0 {
            return Err(libc::EROFS);
        }
        Ok(Vec::new())
    }

    fn parent_ino_of(&self, ino: u64) -> u64 {
        let Some(rel) = self.cache.rel_path(ino) else {
            return FUSE_ROOT_ID;
        };
        match crate::cache::split_parent_name(&rel) {
            Some((parent_rel, _)) => self.cache.ino_of_path(parent_rel).unwrap_or(FUSE_ROOT_ID),
            None => FUSE_ROOT_ID,
        }
    }

    fn make_entry_out(&self, nodeid: u64, generation: u64, attr: FuseAttr) -> FuseEntryOut {
        FuseEntryOut {
            nodeid,
            generation,
            entry_valid: self.config.entry_ttl.as_secs(),
            attr_valid: self.config.attr_ttl.as_secs(),
            entry_valid_nsec: self.config.entry_ttl.subsec_nanos(),
            attr_valid_nsec: self.config.attr_ttl.subsec_nanos(),
            attr,
        }
    }

    fn encode_entry_out(&self, nodeid: u64, generation: u64, attr: FuseAttr) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(FUSE_ENTRY_OUT_SIZE);
        self.make_entry_out(nodeid, generation, attr)
            .encode(&mut out);
        out.to_vec()
    }

    fn encode_attr_out(&self, attr: FuseAttr) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(FUSE_ATTR_OUT_SIZE);
        FuseAttrOut {
            attr_valid: self.config.attr_ttl.as_secs(),
            attr_valid_nsec: self.config.attr_ttl.subsec_nanos(),
            dummy: 0,
            attr,
        }
        .encode(&mut out);
        out.to_vec()
    }
}

/// Converts Linux `open(2)` flags into SFTP v3 `SSH_FXF_*` flags.
#[must_use]
pub fn posix_open_flags_to_sftp(flags: i32) -> u32 {
    let mut pflags = 0u32;
    match flags & libc::O_ACCMODE {
        libc::O_RDONLY => pflags |= SSH_FXF_READ,
        libc::O_WRONLY => pflags |= SSH_FXF_WRITE,
        libc::O_RDWR => pflags |= SSH_FXF_READ | SSH_FXF_WRITE,
        _ => pflags |= SSH_FXF_READ,
    }
    if (flags & libc::O_CREAT) != 0 {
        pflags |= SSH_FXF_CREAT;
    }
    if (flags & libc::O_TRUNC) != 0 {
        pflags |= SSH_FXF_TRUNC;
    }
    if (flags & libc::O_EXCL) != 0 {
        pflags |= SSH_FXF_EXCL;
    }
    if (flags & libc::O_APPEND) != 0 {
        pflags |= SSH_FXF_APPEND;
    }
    pflags
}
