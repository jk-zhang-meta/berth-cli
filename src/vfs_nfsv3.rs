#![cfg(unix)]

//! Embedded pure-Rust RFC 1813 NFSv3 + MOUNTv3 server and macOS rootless mount
//! manager.
//!
//! Design guarantees:
//! - `#![forbid(unsafe_code)]`: zero `unsafe` blocks anywhere.
//! - Zero async runtime (`tokio`-free): uses `std::net::{TcpListener, TcpStream}`,
//!   dedicated per-connection reader threads, a bounded `rayon::ThreadPool`, and
//!   per-connection `Arc<Mutex<TcpStream>>` writers for full-duplex pipelined
//!   out-of-order XID dispatch with zero head-of-line blocking.
//! - Loopback-only (`127.0.0.1:0`), cryptographically random 128-bit one-shot
//!   export path (`/<32-hex>`), and strict `AUTH_SYS` owner UID validation.
//! - Stable 24-byte filehandles (`[fs_epoch: u64][node_id: u64][generation: u64]`)
//!   that outlive FD LRU eviction and intra-domain `RENAME`.
//! - Stable 1-based monotonic directory snapshot cookies with bounded LRU snapshot
//!   cache (`256` dirs) and `mtime`-bound `cookieverf` validation so Apple XNU
//!   `READDIR`/`READDIRPLUS` pagination stays fast while returning
//!   `NFS3ERR_BAD_COOKIE` on stale evicted continuations per RFC 1813.
//! - Bounded Duplicate Request Cache (DRC) keyed by `(peer_port, xid, proc)` for
//!   all non-idempotent mutating procedures (`CREATE`, `MKDIR`, `SYMLINK`, `MKNOD`,
//!   `REMOVE`, `RMDIR`, `RENAME`, `LINK`).
//! - RFC 1813 §4.4 owner-write accommodation for `0444` files (e.g., `git` pack
//!   and loose object creation) with race-free striped locking, `(dev, ino)`
//!   identity verification, and pinned-FD `fchmod` RAII mode restoration.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
#[cfg(any(target_os = "macos", test))]
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dashmap::DashMap;
use lru::LruCache;
use rayon::{ThreadPool, ThreadPoolBuilder};
use rustix::fs::{AtFlags, CWD, Gid, Mode, OFlags, Timespec, Timestamps, UTIME_NOW, UTIME_OMIT, Uid};

use crate::vfs_core::{
    BackingDomain, BackingKey, NodeEntry, ROOT_NODE_ID, SYNTHETIC_NEVER_INDEX_NODE_ID, VfsCore,
};

// ---------------------------------------------------------------------------
// ONC-RPC (RFC 5531), MOUNTv3, and NFSv3 (RFC 1813) protocol constants
// ---------------------------------------------------------------------------

const RPC_VERSION: u32 = 2;
const MSG_CALL: u32 = 0;
const MSG_REPLY: u32 = 1;

const REPLY_MSG_ACCEPTED: u32 = 0;
const REPLY_MSG_DENIED: u32 = 1;

const ACCEPT_SUCCESS: u32 = 0;
const ACCEPT_PROG_UNAVAIL: u32 = 1;
const ACCEPT_PROG_MISMATCH: u32 = 2;
const ACCEPT_PROC_UNAVAIL: u32 = 3;
const ACCEPT_GARBAGE_ARGS: u32 = 4;

const REJECT_RPC_MISMATCH: u32 = 0;
const REJECT_AUTH_ERROR: u32 = 1;

const AUTH_BADCRED: u32 = 1;
const AUTH_REJECTEDCRED: u32 = 2;

const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;

const NFS_PROGRAM: u32 = 100_003;
const NFS_VERSION: u32 = 3;

const MOUNT_PROGRAM: u32 = 100_005;
const MOUNT_VERSION: u32 = 3;

// MOUNTv3 procedures
const MOUNTPROC3_NULL: u32 = 0;
const MOUNTPROC3_MNT: u32 = 1;
const MOUNTPROC3_DUMP: u32 = 2;
const MOUNTPROC3_UMNT: u32 = 3;
const MOUNTPROC3_UMNTALL: u32 = 4;
const MOUNTPROC3_EXPORT: u32 = 5;

// MOUNTv3 status codes
const MNT3_OK: u32 = 0;
const MNT3ERR_ACCES: u32 = 13;

// NFSv3 procedures
const NFSPROC3_NULL: u32 = 0;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_SETATTR: u32 = 2;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_ACCESS: u32 = 4;
const NFSPROC3_READLINK: u32 = 5;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_MKDIR: u32 = 9;
const NFSPROC3_SYMLINK: u32 = 10;
const NFSPROC3_MKNOD: u32 = 11;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_RMDIR: u32 = 13;
const NFSPROC3_RENAME: u32 = 14;
const NFSPROC3_LINK: u32 = 15;
const NFSPROC3_READDIR: u32 = 16;
const NFSPROC3_READDIRPLUS: u32 = 17;
const NFSPROC3_FSSTAT: u32 = 18;
const NFSPROC3_FSINFO: u32 = 19;
const NFSPROC3_PATHCONF: u32 = 20;
const NFSPROC3_COMMIT: u32 = 21;

// NFSv3 status codes (RFC 1813 §2.6)
const NFS3_OK: u32 = 0;
const NFS3ERR_PERM: u32 = 1;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_NXIO: u32 = 6;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_XDEV: u32 = 18;
const NFS3ERR_NODEV: u32 = 19;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_FBIG: u32 = 27;
const NFS3ERR_NOSPC: u32 = 28;
const NFS3ERR_ROFS: u32 = 30;
const NFS3ERR_MLINK: u32 = 31;
const NFS3ERR_NAMETOOLONG: u32 = 63;
const NFS3ERR_NOTEMPTY: u32 = 66;
const NFS3ERR_DQUOT: u32 = 69;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_BADHANDLE: u32 = 10001;
const NFS3ERR_NOT_SYNC: u32 = 10002;
const NFS3ERR_BAD_COOKIE: u32 = 10003;
const NFS3ERR_NOTSUPP: u32 = 10004;
const NFS3ERR_TOOSMALL: u32 = 10005;
const NFS3ERR_BADTYPE: u32 = 10007;

// NFSv3 file types (ftype3)
const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3BLK: u32 = 3;
const NF3CHR: u32 = 4;
const NF3LNK: u32 = 5;
const NF3SOCK: u32 = 6;
const NF3FIFO: u32 = 7;

// NFSv3 ACCESS3 bitmask
const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;
const ACCESS3_MODIFY: u32 = 0x0004;
const ACCESS3_EXTEND: u32 = 0x0008;
const ACCESS3_DELETE: u32 = 0x0010;
const ACCESS3_EXECUTE: u32 = 0x0020;

// NFSv3 WRITE stability levels
const UNSTABLE: u32 = 0;
const DATA_SYNC: u32 = 1;
const FILE_SYNC: u32 = 2;

// NFSv3 CREATE modes
const CREATE_UNCHECKED: u32 = 0;
const CREATE_GUARDED: u32 = 1;
const CREATE_EXCLUSIVE: u32 = 2;

// NFSv3 time_how
const DONT_CHANGE: u32 = 0;
const SET_TO_SERVER_TIME: u32 = 1;
const SET_TO_CLIENT_TIME: u32 = 2;

// NFSv3 FSINFO properties
const FSF3_LINK: u32 = 0x0001;
const FSF3_SYMLINK: u32 = 0x0002;
const FSF3_HOMOGENEOUS: u32 = 0x0008;
const FSF3_CANSETTIME: u32 = 0x0010;

// Transfer and framing limits
const NFS3_RTMAX: u32 = 1_048_576;
const NFS3_RTPREF: u32 = 1_048_576;
const NFS3_RTMULT: u32 = 4_096;
const NFS3_WTMAX: u32 = 1_048_576;
const NFS3_WTPREF: u32 = 1_048_576;
const NFS3_WTMULT: u32 = 4_096;
const NFS3_DTPREF: u32 = 262_144;

/// Maximum single ONC-RPC TCP message (2 MiB payload + 64 KiB header headroom).
const MAX_RPC_RECORD_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024;
const NFS3_FHSIZE: usize = 64;
const OUR_FHSIZE: usize = 24;
const MAX_AUTH_OPAQUE_LEN: usize = 400;
const MAX_NAME_BYTES: usize = 4096;
const MAX_PATH_BYTES: usize = 65_536;

const DRC_CAPACITY: usize = 2_048;
const DIR_SNAPSHOT_CAPACITY: usize = 256;
const EXCLUSIVE_VERF_CAPACITY: usize = 4_096;
const OWNER_WRITE_LOCK_STRIPES: usize = 64;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const MAX_RPC_FRAGMENTS_PER_MSG: usize = 64;
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

const METADATA_NEVER_INDEX_NAME: &str = ".metadata_never_index";

// ---------------------------------------------------------------------------
// Public API types
// ---------------------------------------------------------------------------

/// Configuration for the embedded loopback NFSv3 + MOUNTv3 server.
#[derive(Clone)]
pub struct NfsServerConfig {
    pub vfs: Arc<VfsCore>,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub max_inflight_rpcs: usize,
    pub max_inflight_bytes: usize,
    pub worker_threads: usize,
}

impl fmt::Debug for NfsServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NfsServerConfig")
            .field("owner_uid", &self.owner_uid)
            .field("owner_gid", &self.owner_gid)
            .field("max_inflight_rpcs", &self.max_inflight_rpcs)
            .field("max_inflight_bytes", &self.max_inflight_bytes)
            .field("worker_threads", &self.worker_threads)
            .finish()
    }
}

/// Live server telemetry snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NfsServerStats {
    pub total_rpcs: u64,
    pub inflight_rpcs: usize,
    pub active_connections: usize,
}

/// Running embedded RFC 1813 NFSv3 + MOUNTv3 TCP server handle.
pub struct NfsServerHandle {
    port: u16,
    export_path: String,
    state: Arc<NfsServerState>,
    accept_thread: Option<JoinHandle<()>>,
    shutdown_on_drop: bool,
}

impl fmt::Debug for NfsServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NfsServerHandle")
            .field("port", &self.port)
            .field("export_path", &self.export_path)
            .field("stats", &self.stats())
            .finish()
    }
}

impl NfsServerHandle {
    /// Binds `127.0.0.1:0`, initializes the worker pool, and starts serving
    /// ONC-RPC MOUNTv3 + NFSv3 requests immediately.
    pub fn start(config: NfsServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();

        let export_uuid = uuid::Uuid::new_v4();
        let export_path = format!("/{}", export_uuid.simple());

        let writeverf_uuid = uuid::Uuid::new_v4();
        let writeverf_bytes = writeverf_uuid.as_bytes();
        let mut writeverf = [0u8; 8];
        writeverf.copy_from_slice(&writeverf_bytes[..8]);

        let worker_threads = config.worker_threads.max(1);
        let max_inflight_rpcs = config.max_inflight_rpcs.max(1);
        let max_inflight_bytes = config.max_inflight_bytes.max(MAX_RPC_RECORD_BYTES);

        let pool = ThreadPoolBuilder::new()
            .num_threads(worker_threads)
            .thread_name(|idx| format!("berth-nfsv3-w{idx}"))
            .build()
            .map_err(|err| io::Error::other(format!("failed to build NFSv3 thread pool: {err}")))?;

        let state = Arc::new(NfsServerState {
            vfs: config.vfs,
            owner_uid: config.owner_uid,
            owner_gid: config.owner_gid,
            export_path: export_path.clone(),
            export_consumed: AtomicBool::new(false),
            allow_multiple_mounts: AtomicBool::new(false),
            writeverf,
            shutdown: AtomicBool::new(false),
            total_rpcs: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            next_conn_id: AtomicU64::new(1),
            inflight: InflightLimiter::new(max_inflight_rpcs, max_inflight_bytes),
            pool,
            drc: DrcCache::new(DRC_CAPACITY),
            dir_snapshots: Mutex::new(LruCache::new(
                NonZeroUsize::new(DIR_SNAPSHOT_CAPACITY).expect("non-zero snapshot capacity"),
            )),
            exclusive_verfs: Mutex::new(LruCache::new(
                NonZeroUsize::new(EXCLUSIVE_VERF_CAPACITY).expect("non-zero excl verf capacity"),
            )),
            parent_map: DashMap::new(),
            active_streams: DashMap::new(),
            conn_threads: Mutex::new(Vec::new()),
            owner_write_locks: std::array::from_fn(|_| Mutex::new(())),
        });

        let accept_state = Arc::clone(&state);
        let accept_thread = thread::Builder::new()
            .name(format!("berth-nfsv3-accept-{port}"))
            .spawn(move || accept_loop(listener, accept_state))?;

        Ok(Self {
            port,
            export_path,
            state,
            accept_thread: Some(accept_thread),
            shutdown_on_drop: true,
        })
    }

    /// Loopback TCP port accepting both MOUNTv3 and NFSv3 RPCs.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Cryptographically random 128-bit one-shot export path (`/<32-hex>`).
    pub fn export_path(&self) -> &str {
        &self.export_path
    }

    /// Returns a point-in-time telemetry snapshot.
    pub fn stats(&self) -> NfsServerStats {
        NfsServerStats {
            total_rpcs: self.state.total_rpcs.load(Ordering::Relaxed),
            inflight_rpcs: self.state.inflight.current_rpcs(),
            active_connections: self.state.active_connections.load(Ordering::Relaxed),
        }
    }

    /// Idempotently shuts down the listener, closes active connections, drains
    /// in-flight RPC workers, and joins background threads.
    pub fn shutdown(&mut self) {
        let already_down = self.state.shutdown.swap(true, Ordering::SeqCst);
        self.state.inflight.notify_all();

        if !already_down {
            // Wake blocking accept() immediately on loopback.
            let _ = TcpStream::connect(("127.0.0.1", self.port));
        }

        // Unblock every active connection reader/writer thread immediately.
        self.shutdown_active_streams();

        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }

        // Join all connection reader threads (no new workers can spawn after this).
        let conn_handles: Vec<JoinHandle<()>> = {
            let mut guard = self
                .state
                .conn_threads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in conn_handles {
            let _ = handle.join();
        }

        // Second pass: unblock any connection accepted right before accept_thread
        // exited or any worker still writing a reply after its reader hit EOF.
        self.shutdown_active_streams();

        // Wait until all dispatched worker pool tasks have dropped their permits.
        self.state.inflight.wait_until_drained();
    }

    fn shutdown_active_streams(&self) {
        let streams: Vec<Arc<TcpStream>> = self
            .state
            .active_streams
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect();
        for stream in streams {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Disables automatic shutdown in `Drop` so an active/EBUSY kernel mount is
    /// never stranded without a live server.
    fn detach_keep_running(&mut self) {
        self.shutdown_on_drop = false;
    }

    #[cfg(test)]
    pub(crate) fn set_allow_multiple_mounts(&self, allow: bool) {
        self.state
            .allow_multiple_mounts
            .store(allow, Ordering::SeqCst);
    }

    #[cfg(target_os = "macos")]
    fn is_running(&self) -> bool {
        !self.state.shutdown.load(Ordering::Acquire)
    }
}

impl Drop for NfsServerHandle {
    fn drop(&mut self) {
        if self.shutdown_on_drop {
            self.shutdown();
        }
    }
}

/// Rootless macOS loopback NFSv3 mount lifecycle manager.
pub struct MacOsNfsMount {
    mountpoint: PathBuf,
    server: NfsServerHandle,
    mounted: bool,
    #[cfg(target_os = "macos")]
    mounted_dev: u64,
}

impl fmt::Debug for MacOsNfsMount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsNfsMount")
            .field("mountpoint", &self.mountpoint)
            .field("nfs_port", &self.server.port())
            .field("mounted", &self.mounted)
            .finish()
    }
}

impl MacOsNfsMount {
    /// Safely validates/creates `mountpoint` (defeating symlink-squatting via
    /// `O_NOFOLLOW`, owner UID verification, and `0700` mode enforcement),
    /// cleans up any stale dead NFS mount at `mountpoint`, starts the embedded
    /// NFSv3 server, and mounts it rootlessly via `/sbin/mount_nfs`.
    ///
    /// On non-macOS platforms, returns `io::ErrorKind::Unsupported`.
    #[cfg(target_os = "macos")]
    pub fn mount_rootless(mountpoint: &Path, config: NfsServerConfig) -> io::Result<Self> {
        use std::process::Command;

        validate_mountpoint_path(mountpoint)?;

        // If a dead stale NFS mount already occupies `mountpoint`, clear it first.
        // Never force-unmount an active live mount.
        match check_existing_nfs_mount_state(mountpoint)? {
            ExistingMountState::NotMounted => {}
            ExistingMountState::StaleDead => {
                Self::force_unmount_stale(mountpoint)?;
            }
            ExistingMountState::ActiveLive(existing_port) => {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!(
                        "mountpoint {} already has an active loopback NFS mount on port {}",
                        mountpoint.display(),
                        existing_port
                    ),
                ));
            }
            ExistingMountState::MountedUnknown => {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!(
                        "mountpoint {} is already mounted (refusing to force-unmount live mount)",
                        mountpoint.display()
                    ),
                ));
            }
        }

        ensure_safe_mountpoint_dir(mountpoint, config.owner_uid)?;

        let mut server = NfsServerHandle::start(config)?;
        let port = server.port();
        let mount_opts = format!(
            "vers=3,tcp,port={port},mountport={port},locallocks,nfc,rdirplus,\
             rsize={NFS3_RTMAX},wsize={NFS3_WTMAX},dsize={NFS3_DTPREF},readahead=16,\
             acregmin=2,acregmax=15,acdirmin=2,acdirmax=15,intr,nobrowse"
        );
        let source = format!("127.0.0.1:{}", server.export_path());

        let output = Command::new("/sbin/mount_nfs")
            .arg("-o")
            .arg(&mount_opts)
            .arg(&source)
            .arg(mountpoint)
            .output();

        let output = match output {
            Ok(out) => out,
            Err(err) => {
                server.shutdown();
                return Err(err);
            }
        };

        if !output.status.success() {
            server.shutdown();
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "/sbin/mount_nfs failed (status {}): {}",
                output.status,
                stderr.trim()
            )));
        }

        let mounted_dev = match fs::metadata(mountpoint) {
            Ok(meta) => meta.dev(),
            Err(err) => {
                let unmounted = Command::new("/sbin/umount")
                    .arg(mountpoint)
                    .status()
                    .is_ok_and(|s| s.success())
                    || Self::force_unmount_stale(mountpoint).is_ok()
                    || !is_mountpoint_bound_to_server(mountpoint, port, server.export_path());
                if unmounted {
                    server.shutdown();
                } else {
                    server.detach_keep_running();
                }
                return Err(err);
            }
        };

        Ok(Self {
            mountpoint: mountpoint.to_path_buf(),
            server,
            mounted: true,
            mounted_dev,
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn mount_rootless(_mountpoint: &Path, _config: NfsServerConfig) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsNfsMount::mount_rootless is only supported on macOS",
        ))
    }

    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    pub fn nfs_port(&self) -> u16 {
        self.server.port()
    }

    #[cfg(target_os = "macos")]
    pub fn is_healthy(&self) -> bool {
        if !self.mounted || !self.server.is_running() {
            return false;
        }
        // Verify kernel mount table first (without sending NFS RPCs) that this
        // mountpoint is still backed by OUR server's export path and TCP port.
        let Ok(Some(info)) = inspect_nfs_mount_at(&self.mountpoint) else {
            return false;
        };
        if !mounted_info_matches_server(&info, self.server.port(), self.server.export_path()) {
            return false;
        }
        match fs::metadata(&self.mountpoint) {
            Ok(meta) => meta.dev() == self.mounted_dev,
            Err(_) => false,
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn is_healthy(&self) -> bool {
        false
    }

    /// Flushes dirty kernel buffers (`sync`), gracefully unmounts via
    /// `/sbin/umount` (never force-unmounting a live mount), and shuts down the
    /// embedded NFSv3 server ONLY after unmount succeeds (or the mountpoint is
    /// confirmed already unmounted). On `ResourceBusy`, leaves `self.server`
    /// running so the hard mount is never stranded.
    #[cfg(target_os = "macos")]
    pub fn unmount_graceful(&mut self) -> io::Result<()> {
        use std::process::Command;

        if !self.mounted {
            self.server.shutdown();
            return Ok(());
        }

        let mut last_err = String::new();
        for delay_ms in [0u64, 50, 100, 200] {
            if delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            rustix::fs::sync();

            let output = Command::new("/sbin/umount").arg(&self.mountpoint).output()?;
            if output.status.success() {
                self.mounted = false;
                self.server.shutdown();
                return Ok(());
            }
            last_err = String::from_utf8_lossy(&output.stderr).trim().to_string();

            // If the mountpoint was already unmounted externally (no longer
            // bound to our server), shut down cleanly.
            if !is_mountpoint_bound_to_server(
                &self.mountpoint,
                self.server.port(),
                self.server.export_path(),
            ) {
                self.mounted = false;
                self.server.shutdown();
                return Ok(());
            }
        }

        Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!(
                "graceful /sbin/umount {} failed (leaving NFS server running to avoid hang): {}",
                self.mountpoint.display(),
                last_err
            ),
        ))
    }

    #[cfg(not(target_os = "macos"))]
    pub fn unmount_graceful(&mut self) -> io::Result<()> {
        self.mounted = false;
        self.server.shutdown();
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsNfsMount::unmount_graceful is only supported on macOS",
        ))
    }

    /// Force-unmounts this mountpoint (`/sbin/umount -f`, fallback
    /// `/usr/sbin/diskutil unmount force`) FIRST, and shuts down the embedded
    /// NFSv3 server ONLY once the mountpoint is confirmed unmounted.
    #[cfg(target_os = "macos")]
    pub fn unmount_force(&mut self) -> io::Result<()> {
        if !self.mounted {
            self.server.shutdown();
            return Ok(());
        }

        rustix::fs::sync();

        match Self::force_unmount_stale(&self.mountpoint) {
            Ok(()) => {
                self.mounted = false;
                self.server.shutdown();
                Ok(())
            }
            Err(err) => {
                if !is_mountpoint_bound_to_server(
                    &self.mountpoint,
                    self.server.port(),
                    self.server.export_path(),
                ) {
                    self.mounted = false;
                    self.server.shutdown();
                    return Ok(());
                }
                Err(err)
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn unmount_force(&mut self) -> io::Result<()> {
        self.mounted = false;
        self.server.shutdown();
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsNfsMount::unmount_force is only supported on macOS",
        ))
    }

    /// Force-unmounts a dead/stale mountpoint (`/sbin/umount -f`, fallback
    /// `/usr/sbin/diskutil unmount force`). ONLY for dead daemon recovery!
    #[cfg(target_os = "macos")]
    pub fn force_unmount_stale(mountpoint: &Path) -> io::Result<()> {
        use std::process::Command;

        let umount_out = Command::new("/sbin/umount")
            .arg("-f")
            .arg(mountpoint)
            .output()?;
        if umount_out.status.success() {
            return Ok(());
        }
        let umount_err = String::from_utf8_lossy(&umount_out.stderr)
            .trim()
            .to_string();

        let diskutil_out = Command::new("/usr/sbin/diskutil")
            .arg("unmount")
            .arg("force")
            .arg(mountpoint)
            .output()?;
        if diskutil_out.status.success() {
            return Ok(());
        }
        let diskutil_err = String::from_utf8_lossy(&diskutil_out.stderr)
            .trim()
            .to_string();

        Err(io::Error::other(format!(
            "failed to force-unmount stale {}: umount -f ({umount_err}); diskutil ({diskutil_err})",
            mountpoint.display()
        )))
    }

    #[cfg(not(target_os = "macos"))]
    pub fn force_unmount_stale(_mountpoint: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsNfsMount::force_unmount_stale is only supported on macOS",
        ))
    }
}

impl Drop for MacOsNfsMount {
    fn drop(&mut self) {
        if self.mounted {
            if let Err(err) = self.unmount_graceful() {
                if self.mounted {
                    // Never shut down the NFS server while the kernel mount is still
                    // active/EBUSY: stranding a hard NFS mount without a live server
                    // hangs macOS processes in uninterruptible D-state.
                    self.server.detach_keep_running();
                    tracing::error!(
                        mountpoint = %self.mountpoint.display(),
                        nfs_port = self.server.port(),
                        error = %err,
                        "MacOsNfsMount graceful unmount failed during Drop; leaving NFSv3 server running"
                    );
                    return;
                }
            }
        }
        self.server.shutdown();
    }
}

#[cfg(any(target_os = "macos", test))]
fn validate_mountpoint_path(mountpoint: &Path) -> io::Result<()> {
    use std::path::Component;

    if !mountpoint.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mountpoint must be absolute: {}", mountpoint.display()),
        ));
    }
    for comp in mountpoint.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mountpoint must not contain '..': {}", mountpoint.display()),
            ));
        }
    }
    if mountpoint.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mountpoint must not be root: {}", mountpoint.display()),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn ensure_safe_mountpoint_dir(mountpoint: &Path, owner_uid: u32) -> io::Result<()> {
    let mode_0700 = Mode::from_raw_mode(0o700 as _);
    match rustix::fs::mkdir(mountpoint, mode_0700) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => {}
        Err(err) => return Err(io::Error::from(err)),
    }

    let dir_fd = rustix::fs::open(
        mountpoint,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing unsafe mountpoint {} (O_NOFOLLOW|O_DIRECTORY failed): {}",
                mountpoint.display(),
                err
            ),
        )
    })?;

    let st = rustix::fs::fstat(&dir_fd).map_err(io::Error::from)?;
    if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mountpoint is not a directory: {}", mountpoint.display()),
        ));
    }
    if st.st_uid != owner_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "mountpoint {} owned by uid {} (expected {})",
                mountpoint.display(),
                st.st_uid,
                owner_uid
            ),
        ));
    }
    if (st.st_mode as u32 & 0o7777) != 0o700 {
        rustix::fs::fchmod(&dir_fd, mode_0700).map_err(io::Error::from)?;
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountedNfsInfo {
    export_path: String,
    port: Option<u16>,
    marked_dead: bool,
}

#[cfg(any(target_os = "macos", test))]
fn mounted_info_matches_server(info: &MountedNfsInfo, port: u16, export_path: &str) -> bool {
    !info.marked_dead && info.export_path == export_path && info.port == Some(port)
}

#[cfg(any(target_os = "macos", test))]
fn normalize_mountpoint_str(mp: &str) -> &str {
    if mp.len() > 1 {
        mp.trim_end_matches('/')
    } else {
        mp
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_mount_and_nfsstat(
    mountpoint: &str,
    mount_stdout: &str,
    nfsstat_stdout: Option<&str>,
) -> Option<MountedNfsInfo> {
    let mp = normalize_mountpoint_str(mountpoint);
    let alt_mp = format!("/private{mp}");
    let candidates = [mp, alt_mp.as_str()];

    let mut matched_mp: Option<&str> = None;
    let mut export_path = String::new();
    let mut port: Option<u16> = None;

    for line in mount_stdout.lines() {
        let Some(rest) = line.strip_prefix("127.0.0.1:") else {
            continue;
        };
        for cand in candidates {
            let needle = format!(" on {cand} (nfs");
            if let Some((exp, opts)) = rest.split_once(&needle) {
                matched_mp = Some(cand);
                export_path = exp.to_string();
                port = extract_port_param(opts);
                break;
            }
        }
        if matched_mp.is_some() {
            break;
        }
    }

    let matched_mp = matched_mp?;
    let mut marked_dead = false;

    if let Some(text) = nfsstat_stdout {
        let header_primary = format!("{matched_mp} from 127.0.0.1:");
        let header_orig = format!("{mp} from 127.0.0.1:");
        let mut in_section = false;

        for line in text.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') && !line.is_empty() {
                if let Some(exp) = line
                    .strip_prefix(&header_primary)
                    .or_else(|| line.strip_prefix(&header_orig))
                {
                    in_section = true;
                    let trimmed = exp.trim();
                    if !trimmed.is_empty() {
                        export_path = trimmed.to_string();
                    }
                } else {
                    in_section = false;
                }
                continue;
            }
            if !in_section {
                continue;
            }
            if let Some(p) = extract_port_param(line) {
                port = Some(p);
            }
            // Only inspect non-path status lines so a random hex export UUID
            // containing the digits "dead" never triggers a false positive.
            let trimmed_lower = line.trim_start().to_ascii_lowercase();
            if !trimmed_lower.starts_with('/')
                && (trimmed_lower.contains("not responding")
                    || trimmed_lower
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|tok| tok == "dead"))
            {
                marked_dead = true;
            }
        }
    }

    Some(MountedNfsInfo {
        export_path,
        port,
        marked_dead,
    })
}

#[cfg(target_os = "macos")]
fn inspect_nfs_mount_at(mountpoint: &Path) -> io::Result<Option<MountedNfsInfo>> {
    use std::process::Command;

    let out = Command::new("/sbin/mount").output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "/sbin/mount failed with status {}",
            out.status
        )));
    }
    let mount_stdout = String::from_utf8_lossy(&out.stdout);
    let nfsstat_stdout = Command::new("/usr/bin/nfsstat")
        .arg("-m")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

    let mp_str = mountpoint.display().to_string();
    Ok(parse_mount_and_nfsstat(
        &mp_str,
        &mount_stdout,
        nfsstat_stdout.as_deref(),
    ))
}

#[cfg(target_os = "macos")]
fn is_mountpoint_bound_to_server(mountpoint: &Path, port: u16, export_path: &str) -> bool {
    match inspect_nfs_mount_at(mountpoint) {
        Ok(None) => false,
        Ok(Some(info)) => info.export_path == export_path || info.port == Some(port),
        Err(_) => true, // Fail closed: never shut down server if mount state is unknown.
    }
}

#[cfg(target_os = "macos")]
enum ExistingMountState {
    NotMounted,
    ActiveLive(u16),
    StaleDead,
    MountedUnknown,
}

#[cfg(target_os = "macos")]
fn check_existing_nfs_mount_state(mountpoint: &Path) -> io::Result<ExistingMountState> {
    let Some(info) = inspect_nfs_mount_at(mountpoint)? else {
        return Ok(ExistingMountState::NotMounted);
    };

    if info.marked_dead {
        return Ok(ExistingMountState::StaleDead);
    }

    if let Some(port) = info.port {
        // Probe with an actual NFSv3 NULL RPC rather than blindly trusting any
        // unrelated TCP listener that may have reused the old ephemeral port.
        return Ok(if probe_nfsv3_null(port) {
            ExistingMountState::ActiveLive(port)
        } else {
            ExistingMountState::StaleDead
        });
    }

    Ok(ExistingMountState::MountedUnknown)
}

#[cfg(any(target_os = "macos", test))]
fn extract_port_param(text: &str) -> Option<u16> {
    let mut mountport_fallback: Option<u16> = None;
    for token in text.split([',', '(', ')', ' ', '\t']) {
        if let Some(val) = token.strip_prefix("port=") {
            if let Ok(p) = val.parse::<u16>() {
                if p > 0 {
                    return Some(p);
                }
            }
        } else if mountport_fallback.is_none() {
            if let Some(val) = token.strip_prefix("mountport=") {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 {
                        mountport_fallback = Some(p);
                    }
                }
            }
        }
    }
    mountport_fallback
}

/// Sends an ONC-RPC v2 NFSv3 `NULL` (proc 0) ping over loopback TCP and checks
/// for a valid `ACCEPT_SUCCESS` reply matching the sent XID. Prevents stale
/// mount detection from being fooled by an unrelated TCP listener that later
/// bound the same ephemeral port.
#[cfg(any(target_os = "macos", test))]
fn probe_nfsv3_null(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let timeout = Duration::from_millis(500);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let xid = 0x4245_5254u32;
    let mut w = XdrWriter::with_capacity(40);
    w.write_u32(xid);
    w.write_u32(MSG_CALL);
    w.write_u32(RPC_VERSION);
    w.write_u32(NFS_PROGRAM);
    w.write_u32(NFS_VERSION);
    w.write_u32(NFSPROC3_NULL);
    w.write_u32(AUTH_NONE);
    w.write_u32(0);
    w.write_u32(AUTH_NONE);
    w.write_u32(0);
    let frame = w.finish_record_mark();

    if stream.write_all(&frame).is_err() {
        return false;
    }
    let Ok(Some(reply)) = read_rpc_record(&mut stream) else {
        return false;
    };
    let mut r = XdrReader::new(&reply);
    if r.read_u32().ok() != Some(xid)
        || r.read_u32().ok() != Some(MSG_REPLY)
        || r.read_u32().ok() != Some(REPLY_MSG_ACCEPTED)
    {
        return false;
    }
    if r.read_u32().is_err() || r.read_opaque(MAX_AUTH_OPAQUE_LEN).is_err() {
        return false;
    }
    r.read_u32().ok() == Some(ACCEPT_SUCCESS)
}

// ---------------------------------------------------------------------------
// Internal server state, backpressure, DRC, and directory snapshot cache
// ---------------------------------------------------------------------------

struct NfsServerState {
    vfs: Arc<VfsCore>,
    owner_uid: u32,
    owner_gid: u32,
    export_path: String,
    export_consumed: AtomicBool,
    allow_multiple_mounts: AtomicBool,
    writeverf: [u8; 8],
    shutdown: AtomicBool,
    total_rpcs: AtomicU64,
    active_connections: AtomicUsize,
    next_conn_id: AtomicU64,
    inflight: InflightLimiter,
    pool: ThreadPool,
    drc: DrcCache,
    dir_snapshots: Mutex<LruCache<(u64, [u8; 8]), Arc<Vec<DirSnapshotEntry>>>>,
    exclusive_verfs: Mutex<LruCache<u64, [u8; 8]>>,
    parent_map: DashMap<u64, u64>,
    active_streams: DashMap<u64, Arc<TcpStream>>,
    conn_threads: Mutex<Vec<JoinHandle<()>>>,
    owner_write_locks: [Mutex<()>; OWNER_WRITE_LOCK_STRIPES],
}

impl NfsServerState {
    fn make_fh(&self, node_id: u64, generation: u64) -> FileHandle {
        FileHandle {
            fs_epoch: self.vfs.fs_epoch(),
            node_id,
            generation,
        }
    }

    fn synthetic_fh(&self) -> FileHandle {
        self.make_fh(SYNTHETIC_NEVER_INDEX_NODE_ID, self.vfs.fs_epoch())
    }

    fn root_fh(&self) -> FileHandle {
        let root = self.vfs.root_node();
        self.make_fh(root.node_id, root.generation)
    }

    fn synthetic_fattr(&self) -> Fattr3 {
        let now = current_nfstime3();
        Fattr3 {
            ftype: NF3REG,
            mode: 0o444,
            nlink: 1,
            uid: self.owner_uid,
            gid: self.owner_gid,
            size: 0,
            used: 0,
            rdev_major: 0,
            rdev_minor: 0,
            fsid: self.vfs.fs_epoch().max(1),
            fileid: SYNTHETIC_NEVER_INDEX_NODE_ID,
            atime: now,
            mtime: now,
            ctime: now,
        }
    }

    fn record_parent(&self, child_id: u64, parent_id: u64) {
        if child_id != ROOT_NODE_ID && child_id != SYNTHETIC_NEVER_INDEX_NODE_ID {
            self.parent_map.insert(child_id, parent_id);
        }
    }
}

struct InflightCounters {
    rpcs: usize,
    bytes: usize,
}

struct InflightLimiter {
    max_rpcs: usize,
    max_bytes: usize,
    state: Mutex<InflightCounters>,
    cv: Condvar,
    current_rpcs: AtomicUsize,
}

impl InflightLimiter {
    fn new(max_rpcs: usize, max_bytes: usize) -> Self {
        Self {
            max_rpcs,
            max_bytes,
            state: Mutex::new(InflightCounters { rpcs: 0, bytes: 0 }),
            cv: Condvar::new(),
            current_rpcs: AtomicUsize::new(0),
        }
    }

    fn current_rpcs(&self) -> usize {
        self.current_rpcs.load(Ordering::Relaxed)
    }

    fn acquire(&self, bytes: usize, shutdown: &AtomicBool) -> Option<InflightPermit> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !shutdown.load(Ordering::Acquire)
            && (guard.rpcs >= self.max_rpcs
                || (guard.rpcs > 0 && guard.bytes.saturating_add(bytes) > self.max_bytes))
        {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if shutdown.load(Ordering::Acquire) {
            return None;
        }
        guard.rpcs += 1;
        guard.bytes = guard.bytes.saturating_add(bytes);
        self.current_rpcs.store(guard.rpcs, Ordering::Relaxed);
        Some(InflightPermit { bytes })
    }

    fn release(&self, bytes: usize) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.rpcs = guard.rpcs.saturating_sub(1);
        guard.bytes = guard.bytes.saturating_sub(bytes);
        self.current_rpcs.store(guard.rpcs, Ordering::Relaxed);
        self.cv.notify_all();
    }

    fn shrink_bytes(&self, old_bytes: usize, new_bytes: usize) {
        if new_bytes >= old_bytes {
            return;
        }
        let delta = old_bytes - new_bytes;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.bytes = guard.bytes.saturating_sub(delta);
        self.cv.notify_all();
    }

    fn notify_all(&self) {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }

    fn wait_until_drained(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.rpcs > 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct InflightPermit {
    bytes: usize,
}

struct PermitGuard {
    state: Arc<NfsServerState>,
    bytes: usize,
}

impl PermitGuard {
    fn shrink_bytes(&mut self, new_bytes: usize) {
        if new_bytes < self.bytes {
            self.state.inflight.shrink_bytes(self.bytes, new_bytes);
            self.bytes = new_bytes;
        }
    }
}

impl Drop for PermitGuard {
    fn drop(&mut self) {
        self.state.inflight.release(self.bytes);
    }
}

/// Shared RAII handle held by both a connection's reader thread and every
/// worker task spawned for that connection. Keeps the connection's `TcpStream`
/// registered in `active_streams` (and counted in `active_connections`) until
/// ALL spawned worker tasks have finished writing replies, so `shutdown()` can
/// reliably unblock every active writer via `Shutdown::Both`.
struct ConnectionTracker {
    conn_id: u64,
    state: Arc<NfsServerState>,
}

impl Drop for ConnectionTracker {
    fn drop(&mut self) {
        self.state.active_streams.remove(&self.conn_id);
        self.state.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

enum DrcSlotState {
    InProgress,
    Completed(Arc<Vec<u8>>),
    Failed,
}

struct DrcSlot {
    state: Mutex<DrcSlotState>,
    cv: Condvar,
}

impl DrcSlot {
    fn new_in_progress() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(DrcSlotState::InProgress),
            cv: Condvar::new(),
        })
    }

    fn finish(&self, reply: Arc<Vec<u8>>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = DrcSlotState::Completed(reply);
        self.cv.notify_all();
    }

    fn abort(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*guard, DrcSlotState::InProgress) {
            *guard = DrcSlotState::Failed;
            self.cv.notify_all();
        }
    }

    fn wait_for_result(&self) -> Option<Arc<Vec<u8>>> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match &*guard {
                DrcSlotState::InProgress => {
                    guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                DrcSlotState::Completed(bytes) => return Some(Arc::clone(bytes)),
                DrcSlotState::Failed => return None,
            }
        }
    }
}

/// DRC cache key `(peer_port, xid, proc)` so distinct loopback connections
/// reusing the same XID never collide.
type DrcKey = (u16, u32, u32);

struct DrcCache {
    inner: Mutex<LruCache<DrcKey, Arc<DrcSlot>>>,
}

enum DrcReservation {
    Cached(Arc<Vec<u8>>),
    Execute(Arc<DrcSlot>),
}

impl DrcCache {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(LruCache::new(
                NonZeroUsize::new(capacity.max(1)).expect("non-zero DRC capacity"),
            )),
        }
    }

    fn reserve(&self, key: DrcKey) -> DrcReservation {
        loop {
            let existing = {
                let mut cache = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = cache.get(&key) {
                    Some(Arc::clone(slot))
                } else {
                    let slot = DrcSlot::new_in_progress();
                    cache.put(key, Arc::clone(&slot));
                    return DrcReservation::Execute(slot);
                }
            };

            if let Some(slot) = existing {
                if let Some(reply) = slot.wait_for_result() {
                    return DrcReservation::Cached(reply);
                }
                // Prior in-progress slot aborted; remove it and retry reservation.
                let mut cache = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cur) = cache.peek(&key) {
                    if Arc::ptr_eq(cur, &slot) {
                        cache.pop(&key);
                    }
                }
            }
        }
    }
}

struct DrcSlotGuard<'a> {
    cache: &'a DrcCache,
    key: DrcKey,
    slot: Arc<DrcSlot>,
    committed: bool,
}

impl<'a> DrcSlotGuard<'a> {
    fn commit(mut self, reply: Arc<Vec<u8>>) {
        self.slot.finish(reply);
        self.committed = true;
    }
}

impl Drop for DrcSlotGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.slot.abort();
            let mut cache = self.cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = cache.peek(&self.key) {
                if Arc::ptr_eq(cur, &self.slot) {
                    cache.pop(&self.key);
                }
            }
        }
    }
}

#[derive(Clone)]
struct DirSnapshotEntry {
    name: Vec<u8>,
    fileid: u64,
    fh: Option<FileHandle>,
    attr: Option<Fattr3>,
}

// ---------------------------------------------------------------------------
// Core protocol data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileHandle {
    fs_epoch: u64,
    node_id: u64,
    generation: u64,
}

impl FileHandle {
    fn to_bytes(self) -> [u8; OUR_FHSIZE] {
        let mut out = [0u8; OUR_FHSIZE];
        out[0..8].copy_from_slice(&self.fs_epoch.to_be_bytes());
        out[8..16].copy_from_slice(&self.node_id.to_be_bytes());
        out[16..24].copy_from_slice(&self.generation.to_be_bytes());
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != OUR_FHSIZE {
            return None;
        }
        let fs_epoch = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
        let node_id = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
        let generation = u64::from_be_bytes(bytes[16..24].try_into().ok()?);
        Some(Self {
            fs_epoch,
            node_id,
            generation,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct NfsTime3 {
    seconds: u32,
    nseconds: u32,
}

#[derive(Debug, Clone, Copy)]
struct Fattr3 {
    ftype: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    used: u64,
    rdev_major: u32,
    rdev_minor: u32,
    fsid: u64,
    fileid: u64,
    atime: NfsTime3,
    mtime: NfsTime3,
    ctime: NfsTime3,
}

#[derive(Debug, Clone, Copy)]
struct WccAttr {
    size: u64,
    mtime: NfsTime3,
    ctime: NfsTime3,
}

impl From<&Fattr3> for WccAttr {
    fn from(attr: &Fattr3) -> Self {
        Self {
            size: attr.size,
            mtime: attr.mtime,
            ctime: attr.ctime,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum SetTime3 {
    DontChange,
    ServerTime,
    ClientTime(NfsTime3),
}

#[derive(Debug, Clone, Copy)]
struct Sattr3 {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    atime: SetTime3,
    mtime: SetTime3,
}

#[derive(Debug, Clone, Copy)]
enum RpcAuth {
    None,
    Sys { uid: u32, gid: u32 },
    Unsupported,
}

enum ResolvedNode {
    SyntheticNeverIndex,
    Backing(NodeEntry),
}

#[derive(Debug)]
enum DecodeError {
    GarbageArgs,
    BadHandle,
}

// ---------------------------------------------------------------------------
// XDR Reader & Writer
// ---------------------------------------------------------------------------

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        if self.remaining() < 4 {
            return Err(DecodeError::GarbageArgs);
        }
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_u64(&mut self) -> Result<u64, DecodeError> {
        if self.remaining() < 8 {
            return Err(DecodeError::GarbageArgs);
        }
        let slice: [u8; 8] = self.buf[self.pos..self.pos + 8]
            .try_into()
            .map_err(|_| DecodeError::GarbageArgs)?;
        self.pos += 8;
        Ok(u64::from_be_bytes(slice))
    }

    fn read_bool(&mut self) -> Result<bool, DecodeError> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::GarbageArgs),
        }
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let padded = xdr_pad_len(N);
        if self.remaining() < padded {
            return Err(DecodeError::GarbageArgs);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += padded;
        Ok(out)
    }

    fn read_opaque(&mut self, max_len: usize) -> Result<&'a [u8], DecodeError> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(DecodeError::GarbageArgs);
        }
        let padded = xdr_pad_len(len);
        if self.remaining() < padded {
            return Err(DecodeError::GarbageArgs);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += padded;
        Ok(slice)
    }

    fn read_fh3(&mut self) -> Result<FileHandle, DecodeError> {
        let raw = self.read_opaque(NFS3_FHSIZE)?;
        FileHandle::from_bytes(raw).ok_or(DecodeError::BadHandle)
    }

    fn read_diropargs3(&mut self) -> Result<(FileHandle, &'a [u8]), DecodeError> {
        let dir = self.read_fh3()?;
        let name = self.read_opaque(MAX_NAME_BYTES)?;
        Ok((dir, name))
    }

    fn read_nfstime3(&mut self) -> Result<NfsTime3, DecodeError> {
        let seconds = self.read_u32()?;
        let nseconds = self.read_u32()?;
        Ok(NfsTime3 { seconds, nseconds })
    }

    fn read_set_time3(&mut self) -> Result<SetTime3, DecodeError> {
        match self.read_u32()? {
            DONT_CHANGE => Ok(SetTime3::DontChange),
            SET_TO_SERVER_TIME => Ok(SetTime3::ServerTime),
            SET_TO_CLIENT_TIME => Ok(SetTime3::ClientTime(self.read_nfstime3()?)),
            _ => Err(DecodeError::GarbageArgs),
        }
    }

    fn read_sattr3(&mut self) -> Result<Sattr3, DecodeError> {
        let mode = if self.read_bool()? {
            Some(self.read_u32()?)
        } else {
            None
        };
        let uid = if self.read_bool()? {
            Some(self.read_u32()?)
        } else {
            None
        };
        let gid = if self.read_bool()? {
            Some(self.read_u32()?)
        } else {
            None
        };
        let size = if self.read_bool()? {
            Some(self.read_u64()?)
        } else {
            None
        };
        let atime = self.read_set_time3()?;
        let mtime = self.read_set_time3()?;
        Ok(Sattr3 {
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
        })
    }
}

struct XdrWriter {
    /// First 4 bytes are reserved for the ONC-RPC TCP record-marking fragment header.
    buf: Vec<u8>,
}

impl XdrWriter {
    fn with_capacity(payload_cap: usize) -> Self {
        let mut buf = Vec::with_capacity(4 + payload_cap);
        buf.extend_from_slice(&[0u8; 4]);
        Self { buf }
    }

    fn from_record_payload(payload: &[u8]) -> Self {
        let mut w = Self::with_capacity(payload.len());
        w.buf.extend_from_slice(payload);
        w
    }

    fn payload_len(&self) -> usize {
        self.buf.len().saturating_sub(4)
    }

    fn finish_record_mark(mut self) -> Vec<u8> {
        let payload_len = self.payload_len();
        debug_assert!(payload_len <= 0x7FFF_FFFF);
        let mark = 0x8000_0000u32 | (payload_len as u32);
        self.buf[0..4].copy_from_slice(&mark.to_be_bytes());
        self.buf
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (N % 4)) % 4;
        if pad > 0 {
            self.buf.extend_from_slice(&[0u8; 3][..pad]);
        }
    }

    fn write_opaque(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() % 4)) % 4;
        if pad > 0 {
            self.buf.extend_from_slice(&[0u8; 3][..pad]);
        }
    }

    #[cfg(test)]
    fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_fh3(&mut self, fh: &FileHandle) {
        let raw = fh.to_bytes();
        self.write_opaque(&raw);
    }

    fn write_nfstime3(&mut self, t: &NfsTime3) {
        self.write_u32(t.seconds);
        self.write_u32(t.nseconds);
    }

    fn write_fattr3(&mut self, attr: &Fattr3) {
        self.write_u32(attr.ftype);
        self.write_u32(attr.mode);
        self.write_u32(attr.nlink);
        self.write_u32(attr.uid);
        self.write_u32(attr.gid);
        self.write_u64(attr.size);
        self.write_u64(attr.used);
        self.write_u32(attr.rdev_major);
        self.write_u32(attr.rdev_minor);
        self.write_u64(attr.fsid);
        self.write_u64(attr.fileid);
        self.write_nfstime3(&attr.atime);
        self.write_nfstime3(&attr.mtime);
        self.write_nfstime3(&attr.ctime);
    }

    fn write_post_op_attr(&mut self, attr: Option<&Fattr3>) {
        match attr {
            Some(a) => {
                self.write_bool(true);
                self.write_fattr3(a);
            }
            None => self.write_bool(false),
        }
    }

    fn write_wcc_attr(&mut self, attr: &WccAttr) {
        self.write_u64(attr.size);
        self.write_nfstime3(&attr.mtime);
        self.write_nfstime3(&attr.ctime);
    }

    fn write_pre_op_attr(&mut self, attr: Option<&WccAttr>) {
        match attr {
            Some(a) => {
                self.write_bool(true);
                self.write_wcc_attr(a);
            }
            None => self.write_bool(false),
        }
    }

    fn write_wcc_data(&mut self, before: Option<&WccAttr>, after: Option<&Fattr3>) {
        self.write_pre_op_attr(before);
        self.write_post_op_attr(after);
    }

    fn write_post_op_fh3(&mut self, fh: Option<&FileHandle>) {
        match fh {
            Some(h) => {
                self.write_bool(true);
                self.write_fh3(h);
            }
            None => self.write_bool(false),
        }
    }

    fn write_rpc_accepted_header(&mut self, xid: u32, accept_stat: u32) {
        self.write_u32(xid);
        self.write_u32(MSG_REPLY);
        self.write_u32(REPLY_MSG_ACCEPTED);
        // AUTH_NONE reply verifier
        self.write_u32(AUTH_NONE);
        self.write_u32(0);
        self.write_u32(accept_stat);
    }

    fn write_rpc_denied_header(&mut self, xid: u32, reject_stat: u32) {
        self.write_u32(xid);
        self.write_u32(MSG_REPLY);
        self.write_u32(REPLY_MSG_DENIED);
        self.write_u32(reject_stat);
    }
}

#[inline]
const fn xdr_pad_len(len: usize) -> usize {
    (len + 3) & !3
}

// ---------------------------------------------------------------------------
// TCP listener, record-marked framing, and pipelined concurrent XID dispatch
// ---------------------------------------------------------------------------

fn try_increment_connections(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
}

fn accept_loop(listener: TcpListener, state: Arc<NfsServerState>) {
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(err) => {
                if state.shutdown.load(Ordering::Acquire) {
                    break;
                }
                tracing::warn!(error = %err, "NFSv3 accept error");
                continue;
            }
        };

        if state.shutdown.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            break;
        }

        if !peer.ip().is_loopback() {
            tracing::warn!(peer = %peer, "rejecting non-loopback NFSv3 peer");
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }

        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(TCP_WRITE_TIMEOUT));

        if !try_increment_connections(&state.active_connections, MAX_CONCURRENT_CONNECTIONS) {
            tracing::warn!(
                peer = %peer,
                limit = MAX_CONCURRENT_CONNECTIONS,
                "rejecting NFSv3 connection: concurrent connection limit reached"
            );
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }

        let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let conn_tracker = Arc::new(ConnectionTracker {
            conn_id,
            state: Arc::clone(&state),
        });

        let reader_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(error = %err, "failed to clone NFSv3 TcpStream");
                continue;
            }
        };
        let shutdown_stream = match stream.try_clone() {
            Ok(s) => Arc::new(s),
            Err(err) => {
                tracing::warn!(error = %err, "failed to clone shutdown TcpStream");
                continue;
            }
        };

        state.active_streams.insert(conn_id, shutdown_stream);
        if state.shutdown.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            break;
        }

        let write_stream = Arc::new(Mutex::new(stream));
        let conn_state = Arc::clone(&state);
        let peer_port = peer.port();

        match thread::Builder::new()
            .name(format!("berth-nfsv3-conn-{conn_id}"))
            .spawn(move || {
                connection_reader_loop(
                    conn_id,
                    peer_port,
                    reader_stream,
                    write_stream,
                    conn_state,
                    conn_tracker,
                );
            }) {
            Ok(handle) => {
                let mut threads = state.conn_threads.lock().unwrap_or_else(|e| e.into_inner());
                threads.retain(|h| !h.is_finished());
                threads.push(handle);
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to spawn NFSv3 connection reader thread");
            }
        }
    }
}

fn connection_reader_loop(
    conn_id: u64,
    peer_port: u16,
    mut read_stream: TcpStream,
    write_stream: Arc<Mutex<TcpStream>>,
    state: Arc<NfsServerState>,
    conn_tracker: Arc<ConnectionTracker>,
) {
    loop {
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }

        let (msg, permit_guard) = match read_rpc_record_with_permit(&mut read_stream, &state) {
            Ok(Some(pair)) => pair,
            Ok(None) => break, // clean EOF or shutdown
            Err(err) => {
                if !state.shutdown.load(Ordering::Acquire) {
                    tracing::debug!(conn_id, error = %err, "NFSv3 connection closed");
                }
                break;
            }
        };

        let task_state = Arc::clone(&state);
        let task_writer = Arc::clone(&write_stream);
        let task_tracker = Arc::clone(&conn_tracker);
        state.pool.spawn(move || {
            // Drop order: `_conn_tracker` drops first (releasing `active_streams`
            // once the reader and all workers finish), then `_permit_guard`
            // releases the inflight slot so `wait_until_drained()` observes full
            // cleanup.
            let _permit_guard = permit_guard;
            let _conn_tracker = task_tracker;

            let reply = dispatch_rpc_message(&task_state, peer_port, &msg);
            if !reply.is_empty() {
                let mut guard = task_writer.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(err) = guard.write_all(&reply) {
                    if !task_state.shutdown.load(Ordering::Acquire) {
                        tracing::debug!(conn_id, error = %err, "NFSv3 reply write failed");
                    }
                    let _ = guard.shutdown(Shutdown::Both);
                }
            }
        });
    }
}

/// Reads one complete ONC-RPC record-marked TCP message while acquiring an
/// inflight RPC + byte permit BEFORE reading large payloads, enforcing both
/// `MAX_RPC_RECORD_BYTES` and `MAX_RPC_FRAGMENTS_PER_MSG`.
fn read_rpc_record_with_permit(
    stream: &mut TcpStream,
    state: &Arc<NfsServerState>,
) -> io::Result<Option<(Vec<u8>, PermitGuard)>> {
    let mut record = Vec::new();
    let mut permit_guard: Option<PermitGuard> = None;
    let mut frag_count = 0usize;

    loop {
        let mut hdr = [0u8; 4];
        match stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && frag_count == 0 => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }

        frag_count += 1;
        if frag_count > MAX_RPC_FRAGMENTS_PER_MSG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ONC-RPC fragment count exceeds cap {}",
                    MAX_RPC_FRAGMENTS_PER_MSG
                ),
            ));
        }

        let raw = u32::from_be_bytes(hdr);
        let is_last = (raw & 0x8000_0000) != 0;
        let frag_len = (raw & 0x7FFF_FFFF) as usize;

        let next_total = record.len().saturating_add(frag_len);
        if next_total > MAX_RPC_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ONC-RPC record length {} exceeds cap {}",
                    next_total, MAX_RPC_RECORD_BYTES
                ),
            ));
        }

        if permit_guard.is_none() {
            let reserve_bytes = if is_last {
                frag_len
            } else {
                MAX_RPC_RECORD_BYTES
            };
            let Some(permit) = state.inflight.acquire(reserve_bytes, &state.shutdown) else {
                return Ok(None);
            };
            permit_guard = Some(PermitGuard {
                state: Arc::clone(state),
                bytes: permit.bytes,
            });
        }

        if frag_len > 0 {
            let start = record.len();
            record.resize(next_total, 0);
            stream.read_exact(&mut record[start..next_total])?;
        }

        if is_last {
            let mut guard = permit_guard.expect("permit acquired on first fragment");
            guard.shrink_bytes(record.len());
            return Ok(Some((record, guard)));
        }
    }
}

/// Reads one complete ONC-RPC record-marked TCP message, reassembling multiple
/// fragments and enforcing `MAX_RPC_RECORD_BYTES` and `MAX_RPC_FRAGMENTS_PER_MSG`.
#[cfg(any(target_os = "macos", test))]
fn read_rpc_record(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut record = Vec::new();
    let mut frag_count = 0usize;

    loop {
        let mut hdr = [0u8; 4];
        match stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && frag_count == 0 => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }

        frag_count += 1;
        if frag_count > MAX_RPC_FRAGMENTS_PER_MSG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ONC-RPC fragment count exceeds cap {}",
                    MAX_RPC_FRAGMENTS_PER_MSG
                ),
            ));
        }

        let raw = u32::from_be_bytes(hdr);
        let is_last = (raw & 0x8000_0000) != 0;
        let frag_len = (raw & 0x7FFF_FFFF) as usize;

        if record.len().saturating_add(frag_len) > MAX_RPC_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ONC-RPC record length {} exceeds cap {}",
                    record.len().saturating_add(frag_len),
                    MAX_RPC_RECORD_BYTES
                ),
            ));
        }

        let start = record.len();
        record.resize(start + frag_len, 0);
        if frag_len > 0 {
            stream.read_exact(&mut record[start..start + frag_len])?;
        }

        if is_last {
            return Ok(Some(record));
        }
    }
}

// ---------------------------------------------------------------------------
// ONC-RPC dispatch & authentication
// ---------------------------------------------------------------------------

fn dispatch_rpc_message(state: &NfsServerState, peer_port: u16, msg: &[u8]) -> Vec<u8> {
    state.total_rpcs.fetch_add(1, Ordering::Relaxed);

    let mut r = XdrReader::new(msg);
    let Ok(xid) = r.read_u32() else {
        return Vec::new();
    };
    let Ok(msg_type) = r.read_u32() else {
        return Vec::new();
    };
    if msg_type != MSG_CALL {
        return Vec::new();
    }

    let Ok(rpcvers) = r.read_u32() else {
        return encode_rpc_accept_error(xid, ACCEPT_GARBAGE_ARGS);
    };
    if rpcvers != RPC_VERSION {
        let mut w = XdrWriter::with_capacity(32);
        w.write_rpc_denied_header(xid, REJECT_RPC_MISMATCH);
        w.write_u32(RPC_VERSION);
        w.write_u32(RPC_VERSION);
        return w.finish_record_mark();
    }

    let (prog, vers, proc_num) = match (r.read_u32(), r.read_u32(), r.read_u32()) {
        (Ok(p), Ok(v), Ok(pr)) => (p, v, pr),
        _ => return encode_rpc_accept_error(xid, ACCEPT_GARBAGE_ARGS),
    };

    let auth = match parse_rpc_auth(&mut r) {
        Ok(a) => a,
        Err(()) => return encode_rpc_auth_error(xid, AUTH_BADCRED),
    };

    // Parse and ignore verifier body (usually AUTH_NONE).
    if r.read_u32().is_err() || r.read_opaque(MAX_AUTH_OPAQUE_LEN).is_err() {
        return encode_rpc_auth_error(xid, AUTH_BADCRED);
    }

    match prog {
        MOUNT_PROGRAM => {
            if vers != MOUNT_VERSION {
                return encode_prog_mismatch(xid, MOUNT_VERSION, MOUNT_VERSION);
            }
            dispatch_mountv3(state, xid, proc_num, auth, &mut r)
        }
        NFS_PROGRAM => {
            if vers != NFS_VERSION {
                return encode_prog_mismatch(xid, NFS_VERSION, NFS_VERSION);
            }
            dispatch_nfsv3(state, peer_port, xid, proc_num, auth, &mut r)
        }
        _ => encode_rpc_accept_error(xid, ACCEPT_PROG_UNAVAIL),
    }
}

fn parse_rpc_auth(r: &mut XdrReader<'_>) -> Result<RpcAuth, ()> {
    let flavor = r.read_u32().map_err(|_| ())?;
    let body = r.read_opaque(MAX_AUTH_OPAQUE_LEN).map_err(|_| ())?;
    match flavor {
        AUTH_NONE => Ok(RpcAuth::None),
        AUTH_SYS => {
            let mut ar = XdrReader::new(body);
            let _stamp = ar.read_u32().map_err(|_| ())?;
            let _machinename = ar.read_opaque(255).map_err(|_| ())?;
            let uid = ar.read_u32().map_err(|_| ())?;
            let gid = ar.read_u32().map_err(|_| ())?;
            let gids_len = ar.read_u32().map_err(|_| ())? as usize;
            if gids_len > 64 {
                return Err(());
            }
            for _ in 0..gids_len {
                let _ = ar.read_u32().map_err(|_| ())?;
            }
            Ok(RpcAuth::Sys { uid, gid })
        }
        _ => Ok(RpcAuth::Unsupported),
    }
}

fn is_uid_authorized(state: &NfsServerState, uid: u32) -> bool {
    uid == state.owner_uid || uid == 0
}

fn encode_rpc_accept_error(xid: u32, accept_stat: u32) -> Vec<u8> {
    let mut w = XdrWriter::with_capacity(32);
    w.write_rpc_accepted_header(xid, accept_stat);
    w.finish_record_mark()
}

fn encode_prog_mismatch(xid: u32, low: u32, high: u32) -> Vec<u8> {
    let mut w = XdrWriter::with_capacity(36);
    w.write_rpc_accepted_header(xid, ACCEPT_PROG_MISMATCH);
    w.write_u32(low);
    w.write_u32(high);
    w.finish_record_mark()
}

fn encode_rpc_auth_error(xid: u32, auth_stat: u32) -> Vec<u8> {
    let mut w = XdrWriter::with_capacity(28);
    w.write_rpc_denied_header(xid, REJECT_AUTH_ERROR);
    w.write_u32(auth_stat);
    w.finish_record_mark()
}

// ---------------------------------------------------------------------------
// MOUNTv3 handlers (procedures 0..=5)
// ---------------------------------------------------------------------------

fn dispatch_mountv3(
    state: &NfsServerState,
    xid: u32,
    proc_num: u32,
    auth: RpcAuth,
    r: &mut XdrReader<'_>,
) -> Vec<u8> {
    // Allow AUTH_NONE on NULL, MNT, UMNT, UMNTALL, DUMP, EXPORT; if AUTH_SYS is
    // provided, still verify owner UID!
    match auth {
        RpcAuth::None => {}
        RpcAuth::Sys { uid, .. } if is_uid_authorized(state, uid) => {}
        RpcAuth::Sys { .. } => {
            if proc_num == MOUNTPROC3_MNT {
                let mut w = XdrWriter::with_capacity(32);
                w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                w.write_u32(MNT3ERR_ACCES);
                return w.finish_record_mark();
            }
            return encode_rpc_auth_error(xid, AUTH_REJECTEDCRED);
        }
        RpcAuth::Unsupported => return encode_rpc_auth_error(xid, AUTH_REJECTEDCRED),
    }

    match proc_num {
        MOUNTPROC3_NULL => {
            let mut w = XdrWriter::with_capacity(24);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.finish_record_mark()
        }
        MOUNTPROC3_MNT => {
            let Ok(path_bytes) = r.read_opaque(1024) else {
                return encode_rpc_accept_error(xid, ACCEPT_GARBAGE_ARGS);
            };
            let mut w = XdrWriter::with_capacity(64);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

            let path_matches = path_bytes == state.export_path.as_bytes();
            let allow_multi = state.allow_multiple_mounts.load(Ordering::Acquire);
            let allowed = path_matches
                && (allow_multi
                    || state
                        .export_consumed
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok());

            if !allowed {
                w.write_u32(MNT3ERR_ACCES);
                return w.finish_record_mark();
            }

            let root_fh = state.root_fh();
            w.write_u32(MNT3_OK);
            w.write_fh3(&root_fh);
            // Advertise AUTH_SYS (flavor 1).
            w.write_u32(1);
            w.write_u32(AUTH_SYS);
            w.finish_record_mark()
        }
        MOUNTPROC3_DUMP => {
            // Return empty mountlist so the secret export path is never disclosed.
            let mut w = XdrWriter::with_capacity(28);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_bool(false);
            w.finish_record_mark()
        }
        MOUNTPROC3_UMNT => {
            if r.read_opaque(1024).is_err() {
                return encode_rpc_accept_error(xid, ACCEPT_GARBAGE_ARGS);
            }
            let mut w = XdrWriter::with_capacity(24);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.finish_record_mark()
        }
        MOUNTPROC3_UMNTALL => {
            let mut w = XdrWriter::with_capacity(24);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.finish_record_mark()
        }
        MOUNTPROC3_EXPORT => {
            // Intentionally return empty exports list to prevent local discovery
            // of the cryptographically random one-shot export path.
            let mut w = XdrWriter::with_capacity(28);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_bool(false);
            w.finish_record_mark()
        }
        _ => encode_rpc_accept_error(xid, ACCEPT_PROC_UNAVAIL),
    }
}

// ---------------------------------------------------------------------------
// NFSv3 dispatch & procedure implementations (0..=21)
// ---------------------------------------------------------------------------

fn is_drc_procedure(proc_num: u32) -> bool {
    matches!(
        proc_num,
        NFSPROC3_CREATE
            | NFSPROC3_MKDIR
            | NFSPROC3_SYMLINK
            | NFSPROC3_MKNOD
            | NFSPROC3_REMOVE
            | NFSPROC3_RMDIR
            | NFSPROC3_RENAME
            | NFSPROC3_LINK
    )
}

fn dispatch_nfsv3(
    state: &NfsServerState,
    peer_port: u16,
    xid: u32,
    proc_num: u32,
    auth: RpcAuth,
    r: &mut XdrReader<'_>,
) -> Vec<u8> {
    if proc_num > NFSPROC3_COMMIT {
        return encode_rpc_accept_error(xid, ACCEPT_PROC_UNAVAIL);
    }

    if proc_num == NFSPROC3_NULL {
        match auth {
            RpcAuth::None => {}
            RpcAuth::Sys { uid, .. } if is_uid_authorized(state, uid) => {}
            _ => return encode_rpc_auth_error(xid, AUTH_REJECTEDCRED),
        }
        let mut w = XdrWriter::with_capacity(24);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        return w.finish_record_mark();
    }

    // All non-NULL NFSv3 procedures require AUTH_SYS matching owner_uid (or root 0).
    let (caller_uid, _caller_gid) = match auth {
        RpcAuth::Sys { uid, gid } if is_uid_authorized(state, uid) => (uid, gid),
        _ => return encode_nfs3_status_error(xid, proc_num, NFS3ERR_ACCES),
    };

    if is_drc_procedure(proc_num) {
        let key: DrcKey = (peer_port, xid, proc_num);
        match state.drc.reserve(key) {
            DrcReservation::Cached(cached_payload) => {
                return XdrWriter::from_record_payload(&cached_payload).finish_record_mark();
            }
            DrcReservation::Execute(slot) => {
                let guard = DrcSlotGuard {
                    cache: &state.drc,
                    key,
                    slot,
                    committed: false,
                };
                let framed = execute_nfsv3_proc(state, xid, proc_num, caller_uid, r);
                if framed.len() >= 4 {
                    let payload = Arc::new(framed[4..].to_vec());
                    guard.commit(payload);
                }
                return framed;
            }
        }
    }

    execute_nfsv3_proc(state, xid, proc_num, caller_uid, r)
}

fn execute_nfsv3_proc(
    state: &NfsServerState,
    xid: u32,
    proc_num: u32,
    caller_uid: u32,
    r: &mut XdrReader<'_>,
) -> Vec<u8> {
    let result = match proc_num {
        NFSPROC3_GETATTR => handle_getattr(state, xid, r),
        NFSPROC3_SETATTR => handle_setattr(state, xid, r),
        NFSPROC3_LOOKUP => handle_lookup(state, xid, r),
        NFSPROC3_ACCESS => handle_access(state, xid, caller_uid, r),
        NFSPROC3_READLINK => handle_readlink(state, xid, r),
        NFSPROC3_READ => handle_read(state, xid, r),
        NFSPROC3_WRITE => handle_write(state, xid, r),
        NFSPROC3_CREATE => handle_create(state, xid, r),
        NFSPROC3_MKDIR => handle_mkdir(state, xid, r),
        NFSPROC3_SYMLINK => handle_symlink(state, xid, r),
        NFSPROC3_MKNOD => handle_mknod(state, xid, r),
        NFSPROC3_REMOVE => handle_remove(state, xid, r),
        NFSPROC3_RMDIR => handle_rmdir(state, xid, r),
        NFSPROC3_RENAME => handle_rename(state, xid, r),
        NFSPROC3_LINK => handle_link(state, xid, r),
        NFSPROC3_READDIR => handle_readdir(state, xid, r),
        NFSPROC3_READDIRPLUS => handle_readdirplus(state, xid, r),
        NFSPROC3_FSSTAT => handle_fsstat(state, xid, r),
        NFSPROC3_FSINFO => handle_fsinfo(state, xid, r),
        NFSPROC3_PATHCONF => handle_pathconf(state, xid, r),
        NFSPROC3_COMMIT => handle_commit(state, xid, r),
        _ => return encode_rpc_accept_error(xid, ACCEPT_PROC_UNAVAIL),
    };

    match result {
        Ok(framed) => framed,
        Err(DecodeError::GarbageArgs) => encode_rpc_accept_error(xid, ACCEPT_GARBAGE_ARGS),
        Err(DecodeError::BadHandle) => encode_nfs3_status_error(xid, proc_num, NFS3ERR_BADHANDLE),
    }
}

/// Encodes an RFC 1813 compliant error reply with empty trailing attributes/wcc
/// for any NFSv3 procedure `1..=21`.
fn encode_nfs3_status_error(xid: u32, proc_num: u32, status: u32) -> Vec<u8> {
    let mut w = XdrWriter::with_capacity(48);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
    w.write_u32(status);
    match proc_num {
        NFSPROC3_GETATTR => {}
        NFSPROC3_LOOKUP
        | NFSPROC3_ACCESS
        | NFSPROC3_READLINK
        | NFSPROC3_READ
        | NFSPROC3_READDIR
        | NFSPROC3_READDIRPLUS
        | NFSPROC3_FSSTAT
        | NFSPROC3_FSINFO
        | NFSPROC3_PATHCONF => {
            w.write_post_op_attr(None);
        }
        NFSPROC3_SETATTR
        | NFSPROC3_WRITE
        | NFSPROC3_CREATE
        | NFSPROC3_MKDIR
        | NFSPROC3_SYMLINK
        | NFSPROC3_MKNOD
        | NFSPROC3_REMOVE
        | NFSPROC3_RMDIR
        | NFSPROC3_COMMIT => {
            w.write_wcc_data(None, None);
        }
        NFSPROC3_RENAME => {
            w.write_wcc_data(None, None);
            w.write_wcc_data(None, None);
        }
        NFSPROC3_LINK => {
            w.write_post_op_attr(None);
            w.write_wcc_data(None, None);
        }
        _ => {}
    }
    w.finish_record_mark()
}

// ---------------------------------------------------------------------------
// Filehandle resolution, metadata helpers, and error translation
// ---------------------------------------------------------------------------

fn resolve_handle(state: &NfsServerState, fh: FileHandle) -> Result<ResolvedNode, u32> {
    if fh.fs_epoch != state.vfs.fs_epoch() {
        return Err(NFS3ERR_STALE);
    }
    if fh.node_id == SYNTHETIC_NEVER_INDEX_NODE_ID {
        if !state.vfs.synthesize_metadata_never_index() || fh.generation != state.vfs.fs_epoch() {
            return Err(NFS3ERR_STALE);
        }
        return Ok(ResolvedNode::SyntheticNeverIndex);
    }
    let Some(node) = state.vfs.get_node(fh.node_id) else {
        return Err(NFS3ERR_STALE);
    };
    if node.generation != fh.generation {
        return Err(NFS3ERR_STALE);
    }
    Ok(ResolvedNode::Backing(node))
}

fn fattr_for_backing(state: &NfsServerState, node: &NodeEntry) -> io::Result<Fattr3> {
    let meta = fs::symlink_metadata(&node.backing_path)?;
    Ok(fattr_from_meta(state, node.node_id, &node.backing_path, &meta))
}

fn fattr_from_meta(
    state: &NfsServerState,
    node_id: u64,
    backing_path: &Path,
    meta: &Metadata,
) -> Fattr3 {
    let raw_mode = meta.mode();
    let ftype = ftype_from_raw_mode(raw_mode);
    let size = if ftype == NF3LNK {
        fs::read_link(backing_path)
            .map(|target| {
                state
                    .vfs
                    .rewrite_readlink(target.as_os_str())
                    .as_encoded_bytes()
                    .len() as u64
            })
            .unwrap_or_else(|_| meta.size())
    } else {
        meta.size()
    };

    let rdev = meta.rdev();
    Fattr3 {
        ftype,
        mode: raw_mode & 0o7777,
        nlink: u32::try_from(meta.nlink()).unwrap_or(u32::MAX),
        uid: meta.uid(),
        gid: meta.gid(),
        size,
        used: meta.blocks().saturating_mul(512),
        rdev_major: rustix::fs::major(rdev as _),
        rdev_minor: rustix::fs::minor(rdev as _),
        fsid: state.vfs.fs_epoch().max(1),
        fileid: node_id,
        atime: nfstime3_from_unix(meta.atime(), meta.atime_nsec()),
        mtime: nfstime3_from_unix(meta.mtime(), meta.mtime_nsec()),
        ctime: nfstime3_from_unix(meta.ctime(), meta.ctime_nsec()),
    }
}

fn fattr_for_resolved(state: &NfsServerState, resolved: &ResolvedNode) -> Result<Fattr3, u32> {
    match resolved {
        ResolvedNode::SyntheticNeverIndex => Ok(state.synthetic_fattr()),
        ResolvedNode::Backing(node) => fattr_for_backing(state, node).map_err(io_err_to_nfs3),
    }
}

fn ftype_from_raw_mode(mode: u32) -> u32 {
    match mode & 0o170000 {
        0o100000 => NF3REG,
        0o040000 => NF3DIR,
        0o060000 => NF3BLK,
        0o020000 => NF3CHR,
        0o120000 => NF3LNK,
        0o140000 => NF3SOCK,
        0o010000 => NF3FIFO,
        _ => NF3REG,
    }
}

fn nfstime3_from_unix(sec: i64, nsec: i64) -> NfsTime3 {
    let seconds = if sec <= 0 {
        0
    } else {
        u32::try_from(sec).unwrap_or(u32::MAX)
    };
    let nseconds = nsec.clamp(0, 999_999_999) as u32;
    NfsTime3 { seconds, nseconds }
}

fn current_nfstime3() -> NfsTime3 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(dur) => NfsTime3 {
            seconds: u32::try_from(dur.as_secs()).unwrap_or(u32::MAX),
            nseconds: dur.subsec_nanos(),
        },
        Err(_) => NfsTime3::default(),
    }
}

fn validate_filename_bytes(name: &[u8]) -> Result<&OsStr, u32> {
    if name.is_empty() || name.contains(&b'/') || name.contains(&0) {
        return Err(NFS3ERR_INVAL);
    }
    if name.len() > 255 {
        return Err(NFS3ERR_NAMETOOLONG);
    }
    Ok(OsStr::from_bytes(name))
}

fn validate_mutating_filename(name: &[u8]) -> Result<&OsStr, u32> {
    if name == b"." || name == b".." {
        return Err(NFS3ERR_INVAL);
    }
    validate_filename_bytes(name)
}

fn io_err_to_nfs3(err: io::Error) -> u32 {
    if let Some(code) = err.raw_os_error() {
        let errno = rustix::io::Errno::from_raw_os_error(code);
        return errno_to_nfs3(errno);
    }
    match err.kind() {
        io::ErrorKind::NotFound => NFS3ERR_NOENT,
        io::ErrorKind::PermissionDenied => NFS3ERR_ACCES,
        io::ErrorKind::AlreadyExists => NFS3ERR_EXIST,
        io::ErrorKind::InvalidInput => NFS3ERR_INVAL,
        io::ErrorKind::NotADirectory => NFS3ERR_NOTDIR,
        io::ErrorKind::IsADirectory => NFS3ERR_ISDIR,
        io::ErrorKind::DirectoryNotEmpty => NFS3ERR_NOTEMPTY,
        io::ErrorKind::ReadOnlyFilesystem => NFS3ERR_ROFS,
        io::ErrorKind::Unsupported => NFS3ERR_NOTSUPP,
        io::ErrorKind::CrossesDevices => NFS3ERR_XDEV,
        io::ErrorKind::StorageFull => NFS3ERR_NOSPC,
        _ => NFS3ERR_IO,
    }
}

fn errno_to_nfs3(errno: rustix::io::Errno) -> u32 {
    match errno {
        rustix::io::Errno::PERM => NFS3ERR_PERM,
        rustix::io::Errno::NOENT => NFS3ERR_NOENT,
        rustix::io::Errno::IO => NFS3ERR_IO,
        rustix::io::Errno::NXIO => NFS3ERR_NXIO,
        rustix::io::Errno::ACCESS => NFS3ERR_ACCES,
        rustix::io::Errno::EXIST => NFS3ERR_EXIST,
        rustix::io::Errno::XDEV => NFS3ERR_XDEV,
        rustix::io::Errno::NODEV => NFS3ERR_NODEV,
        rustix::io::Errno::NOTDIR => NFS3ERR_NOTDIR,
        rustix::io::Errno::ISDIR => NFS3ERR_ISDIR,
        rustix::io::Errno::INVAL => NFS3ERR_INVAL,
        rustix::io::Errno::FBIG => NFS3ERR_FBIG,
        rustix::io::Errno::NOSPC => NFS3ERR_NOSPC,
        rustix::io::Errno::ROFS => NFS3ERR_ROFS,
        rustix::io::Errno::MLINK => NFS3ERR_MLINK,
        rustix::io::Errno::NAMETOOLONG => NFS3ERR_NAMETOOLONG,
        rustix::io::Errno::NOTEMPTY => NFS3ERR_NOTEMPTY,
        rustix::io::Errno::DQUOT => NFS3ERR_DQUOT,
        rustix::io::Errno::STALE => NFS3ERR_STALE,
        rustix::io::Errno::NOTSUP | rustix::io::Errno::NOSYS => NFS3ERR_NOTSUPP,
        _ => NFS3ERR_IO,
    }
}

/// RAII guard that unconditionally restores a pinned inode's original mode via
/// `fchmod` after a temporary RFC 1813 §4.4 owner-write accommodation, never
/// mutating a renamed/replaced file at the original path.
struct ModeRestoreGuard {
    pinned_file: File,
    orig_mode: u32,
}

impl Drop for ModeRestoreGuard {
    fn drop(&mut self) {
        if let Err(err) = rustix::fs::fchmod(
            &self.pinned_file,
            Mode::from_raw_mode((self.orig_mode & 0o7777) as _),
        ) {
            tracing::warn!(
                orig_mode = format_args!("{:#o}", self.orig_mode & 0o7777),
                error = %err,
                "failed to restore file mode via fchmod after owner-write accommodation"
            );
        }
    }
}

/// Runs a writable operation on a backing regular file, verifying `(dev, ino)`
/// identity against `node.backing_key` (returning `NFS3ERR_STALE` on mismatch)
/// and applying race-free RFC 1813 §4.4 owner-write accommodation via pinned-FD
/// `fchmod` when `open_cached_file(writable=true)` fails with `EACCES` on a
/// read-only (`0444`) file owned by `owner_uid`.
fn with_writable_file<T, F>(
    state: &NfsServerState,
    node: &NodeEntry,
    op: F,
) -> Result<T, u32>
where
    F: FnOnce(&File) -> io::Result<T>,
{
    let current = state.vfs.get_node(node.node_id).ok_or(NFS3ERR_STALE)?;
    if current.backing_key != node.backing_key {
        return Err(NFS3ERR_STALE);
    }

    match state.vfs.open_cached_file(current.node_id, true) {
        Ok(file) => {
            let meta = file.metadata().map_err(io_err_to_nfs3)?;
            if VfsCore::backing_key_from_meta(&meta) != current.backing_key {
                state.vfs.invalidate_fd(current.node_id);
                return Err(NFS3ERR_STALE);
            }
            op(&file).map_err(io_err_to_nfs3)
        }
        Err(err) if is_eacces(&err) => with_owner_write_pinned_fd(state, &current, op),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(NFS3ERR_STALE),
        Err(err) => Err(io_err_to_nfs3(err)),
    }
}

/// Race-free RFC 1813 §4.4 owner-write accommodation for `0444` files:
/// 1. Acquires the per-node striped mutex and re-checks the current node entry.
/// 2. Opens an `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` pinned FD and verifies its
///    `(dev, ino)` matches `node.backing_key` (`NFS3ERR_STALE` on mismatch).
/// 3. Uses `rustix::fs::fchmod` on the pinned FD to temporarily add `0200` and
///    registers `ModeRestoreGuard` so `orig_mode` is ALWAYS restored on the
///    pinned FD (never via path).
/// 4. Opens a fresh non-cached writable FD (never inserted into `VfsCore`'s
///    `FdCache`), re-verifies its `(dev, ino)`, and executes `op(&fresh)`.
fn with_owner_write_pinned_fd<T, F>(
    state: &NfsServerState,
    node: &NodeEntry,
    op: F,
) -> Result<T, u32>
where
    F: FnOnce(&File) -> io::Result<T>,
{
    let stripe = (node.node_id as usize) % OWNER_WRITE_LOCK_STRIPES;
    let _lock = state.owner_write_locks[stripe]
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let current = state.vfs.get_node(node.node_id).ok_or(NFS3ERR_STALE)?;
    if current.backing_key != node.backing_key {
        return Err(NFS3ERR_STALE);
    }

    let pinned_fd = rustix::fs::open(
        &current.backing_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if err == rustix::io::Errno::NOENT || err == rustix::io::Errno::LOOP {
            NFS3ERR_STALE
        } else {
            errno_to_nfs3(err)
        }
    })?;
    let pinned_file = File::from(pinned_fd);
    let pinned_meta = pinned_file.metadata().map_err(io_err_to_nfs3)?;

    if VfsCore::backing_key_from_meta(&pinned_meta) != current.backing_key {
        return Err(NFS3ERR_STALE);
    }

    let proc_euid = rustix::process::geteuid().as_raw();
    let owned_by_owner = pinned_meta.uid() == state.owner_uid || pinned_meta.uid() == proc_euid;
    let orig_mode = pinned_meta.mode() & 0o7777;

    if !pinned_meta.is_file() || !owned_by_owner || (orig_mode & 0o200) != 0 {
        return Err(NFS3ERR_ACCES);
    }

    let temp_mode = orig_mode | 0o200;
    rustix::fs::fchmod(&pinned_file, Mode::from_raw_mode(temp_mode as _))
        .map_err(errno_to_nfs3)?;
    let _restore = ModeRestoreGuard {
        pinned_file,
        orig_mode,
    };

    // Never leave or insert a temporary writable FD in `VfsCore`'s `FdCache`.
    state.vfs.invalidate_fd(current.node_id);
    let fresh = state
        .vfs
        .open_fresh_file(&current.backing_path, true, false)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                NFS3ERR_STALE
            } else {
                io_err_to_nfs3(err)
            }
        })?;
    let fresh_meta = fresh.metadata().map_err(io_err_to_nfs3)?;
    if VfsCore::backing_key_from_meta(&fresh_meta) != current.backing_key {
        return Err(NFS3ERR_STALE);
    }

    op(&fresh).map_err(io_err_to_nfs3)
}

fn is_eacces(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    err.raw_os_error()
        .map(rustix::io::Errno::from_raw_os_error)
        == Some(rustix::io::Errno::ACCESS)
}

fn apply_sattr(
    state: &NfsServerState,
    node: &NodeEntry,
    sattr: &Sattr3,
    is_symlink: bool,
) -> Result<(), u32> {
    // Validate client-supplied nanosecond bounds first.
    if let SetTime3::ClientTime(t) = sattr.atime {
        if t.nseconds >= 1_000_000_000 {
            return Err(NFS3ERR_INVAL);
        }
    }
    if let SetTime3::ClientTime(t) = sattr.mtime {
        if t.nseconds >= 1_000_000_000 {
            return Err(NFS3ERR_INVAL);
        }
    }

    // 1. uid / gid: no-op if unchanged or unprivileged EPERM in rootless mode.
    if sattr.uid.is_some() || sattr.gid.is_some() {
        let uid_opt = sattr
            .uid
            .filter(|&u| u != u32::MAX)
            .map(Uid::from_raw);
        let gid_opt = sattr
            .gid
            .filter(|&g| g != u32::MAX)
            .map(Gid::from_raw);
        if uid_opt.is_some() || gid_opt.is_some() {
            match rustix::fs::chownat(
                CWD,
                &node.backing_path,
                uid_opt,
                gid_opt,
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(()) => {}
                Err(rustix::io::Errno::PERM | rustix::io::Errno::ACCESS) => {
                    // Rootless non-root daemon: treat unprivileged chown as no-op.
                }
                Err(err) => return Err(errno_to_nfs3(err)),
            }
        }
    }

    // 2. If mode grants owner write and size is also changing, chmod first so
    // truncate succeeds directly; otherwise truncate before chmod (so 0444 works).
    let mode_adds_write = sattr.mode.is_some_and(|m| (m & 0o200) != 0);
    if mode_adds_write && !is_symlink {
        if let Some(m) = sattr.mode {
            rustix::fs::chmod(&node.backing_path, Mode::from_raw_mode((m & 0o7777) as _))
                .map_err(errno_to_nfs3)?;
        }
    }

    if let Some(new_size) = sattr.size {
        if is_symlink {
            return Err(NFS3ERR_INVAL);
        }
        let meta = fs::symlink_metadata(&node.backing_path).map_err(io_err_to_nfs3)?;
        if meta.is_dir() {
            return Err(NFS3ERR_ISDIR);
        }
        if !meta.is_file() {
            return Err(NFS3ERR_INVAL);
        }
        with_writable_file(state, node, |file| file.set_len(new_size))?;
    }

    if !mode_adds_write && !is_symlink {
        if let Some(m) = sattr.mode {
            rustix::fs::chmod(&node.backing_path, Mode::from_raw_mode((m & 0o7777) as _))
                .map_err(errno_to_nfs3)?;
        }
    }

    // 3. Timestamps last so truncate/chmod don't clobber requested mtime.
    if !matches!(sattr.atime, SetTime3::DontChange) || !matches!(sattr.mtime, SetTime3::DontChange) {
        let times = Timestamps {
            last_access: set_time_to_timespec(sattr.atime),
            last_modification: set_time_to_timespec(sattr.mtime),
        };
        rustix::fs::utimensat(CWD, &node.backing_path, &times, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(errno_to_nfs3)?;
    }

    Ok(())
}

fn set_time_to_timespec(t: SetTime3) -> Timespec {
    match t {
        SetTime3::DontChange => Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        SetTime3::ServerTime => Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        },
        SetTime3::ClientTime(nt) => Timespec {
            tv_sec: nt.seconds as i64,
            tv_nsec: nt.nseconds as _,
        },
    }
}

fn write_all_at(file: &File, mut data: &[u8], mut offset: u64) -> io::Result<usize> {
    let mut written = 0usize;
    while !data.is_empty() {
        let n = file.write_at(data, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write_at returned 0 bytes",
            ));
        }
        written += n;
        offset = offset.saturating_add(n as u64);
        data = &data[n..];
    }
    Ok(written)
}

fn read_all_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<usize> {
    let mut total = 0usize;
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            break;
        }
        total += n;
        offset = offset.saturating_add(n as u64);
        buf = &mut buf[n..];
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Individual NFSv3 procedure implementations
// ---------------------------------------------------------------------------

// 1: GETATTR
fn handle_getattr(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let mut w = XdrWriter::with_capacity(128);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let resolved = match resolve_handle(state, fh) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            return Ok(w.finish_record_mark());
        }
    };

    match fattr_for_resolved(state, &resolved) {
        Ok(attr) => {
            w.write_u32(NFS3_OK);
            w.write_fattr3(&attr);
        }
        Err(status) => {
            w.write_u32(status);
        }
    }
    Ok(w.finish_record_mark())
}

// 2: SETATTR
fn handle_setattr(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let sattr = r.read_sattr3()?;
    let guard_check = r.read_bool()?;
    let guard_ctime = if guard_check {
        Some(r.read_nfstime3()?)
    } else {
        None
    };

    let mut w = XdrWriter::with_capacity(160);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let node = match resolve_handle(state, fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_ROFS);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let before_fattr = match fattr_for_backing(state, &node) {
        Ok(a) => a,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };
    let before = WccAttr::from(&before_fattr);

    if let Some(expected_ctime) = guard_ctime {
        if before_fattr.ctime != expected_ctime {
            w.write_u32(NFS3ERR_NOT_SYNC);
            w.write_wcc_data(Some(&before), Some(&before_fattr));
            return Ok(w.finish_record_mark());
        }
    }

    let is_symlink = before_fattr.ftype == NF3LNK;
    match apply_sattr(state, &node, &sattr, is_symlink) {
        Ok(()) => {
            let after = fattr_for_backing(state, &node).ok();
            w.write_u32(NFS3_OK);
            w.write_wcc_data(Some(&before), after.as_ref());
        }
        Err(status) => {
            let after = fattr_for_backing(state, &node).ok();
            w.write_u32(status);
            w.write_wcc_data(Some(&before), after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// 3: LOOKUP
fn handle_lookup(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let mut w = XdrWriter::with_capacity(256);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_post_op_attr(Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_attr = match fattr_for_backing(state, &dir_node) {
        Ok(a) => a,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };
    if dir_attr.ftype != NF3DIR {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    let name = match validate_filename_bytes(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(Some(&dir_attr));
            return Ok(w.finish_record_mark());
        }
    };

    // "." -> self
    if name_bytes == b"." {
        let fh = state.make_fh(dir_node.node_id, dir_node.generation);
        w.write_u32(NFS3_OK);
        w.write_fh3(&fh);
        w.write_post_op_attr(Some(&dir_attr));
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    // ".." -> parent directory (clamped at virtual root so traversal never escapes)
    if name_bytes == b".." {
        let parent_node = resolve_parent_node(state, &dir_node);
        let parent_fh = state.make_fh(parent_node.node_id, parent_node.generation);
        let parent_attr = fattr_for_backing(state, &parent_node).ok();
        w.write_u32(NFS3_OK);
        w.write_fh3(&parent_fh);
        w.write_post_op_attr(parent_attr.as_ref());
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    // Synthetic `.metadata_never_index` at root
    if state.vfs.is_synthetic_never_index(dir_node.node_id, name) {
        let synth_fh = state.synthetic_fh();
        let synth_attr = state.synthetic_fattr();
        w.write_u32(NFS3_OK);
        w.write_fh3(&synth_fh);
        w.write_post_op_attr(Some(&synth_attr));
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    match state.vfs.lookup_child(dir_node.node_id, name) {
        Ok(child) => {
            state.record_parent(child.node_id, dir_node.node_id);
            let child_fh = state.make_fh(child.node_id, child.generation);
            let child_attr = fattr_for_backing(state, &child).ok();
            w.write_u32(NFS3_OK);
            w.write_fh3(&child_fh);
            w.write_post_op_attr(child_attr.as_ref());
            w.write_post_op_attr(Some(&dir_attr));
        }
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(Some(&dir_attr));
        }
    }
    Ok(w.finish_record_mark())
}

fn resolve_parent_node(state: &NfsServerState, dir_node: &NodeEntry) -> NodeEntry {
    if dir_node.node_id == ROOT_NODE_ID {
        return state.vfs.root_node();
    }
    if let Ok(parent) = state.vfs.lookup_child(dir_node.node_id, OsStr::new("..")) {
        return parent;
    }
    if let Some(parent_id) = state.parent_map.get(&dir_node.node_id).map(|v| *v) {
        if let Some(parent) = state.vfs.get_node(parent_id) {
            return parent;
        }
    }
    state.vfs.root_node()
}

// 4: ACCESS
fn handle_access(
    state: &NfsServerState,
    xid: u32,
    caller_uid: u32,
    r: &mut XdrReader<'_>,
) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let requested = r.read_u32()?;

    let mut w = XdrWriter::with_capacity(144);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let resolved = match resolve_handle(state, fh) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    match resolved {
        ResolvedNode::SyntheticNeverIndex => {
            let attr = state.synthetic_fattr();
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some(&attr));
            w.write_u32(requested & ACCESS3_READ);
        }
        ResolvedNode::Backing(node) => match fattr_for_backing(state, &node) {
            Ok(attr) => {
                let granted = compute_access_bits(&attr, caller_uid, state.owner_uid);
                w.write_u32(NFS3_OK);
                w.write_post_op_attr(Some(&attr));
                w.write_u32(requested & granted);
            }
            Err(err) => {
                w.write_u32(io_err_to_nfs3(err));
                w.write_post_op_attr(None);
            }
        },
    }
    Ok(w.finish_record_mark())
}

fn compute_access_bits(attr: &Fattr3, caller_uid: u32, owner_uid: u32) -> u32 {
    let mode = attr.mode;
    let (can_r, can_w, can_x) = if caller_uid == 0 {
        (true, true, (mode & 0o111) != 0 || attr.ftype == NF3DIR)
    } else if caller_uid == attr.uid || caller_uid == owner_uid {
        ((mode & 0o400) != 0, (mode & 0o200) != 0, (mode & 0o100) != 0)
    } else {
        ((mode & 0o004) != 0, (mode & 0o002) != 0, (mode & 0o001) != 0)
    };

    let mut bits = 0u32;
    if attr.ftype == NF3DIR {
        if can_r {
            bits |= ACCESS3_READ;
        }
        if can_x {
            bits |= ACCESS3_LOOKUP;
        }
        if can_w {
            bits |= ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE;
        }
    } else {
        if can_r {
            bits |= ACCESS3_READ;
        }
        if can_w {
            bits |= ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE;
        }
        if can_x {
            bits |= ACCESS3_EXECUTE;
        }
    }
    bits
}

// 5: READLINK
fn handle_readlink(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let mut w = XdrWriter::with_capacity(256);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let node = match resolve_handle(state, fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            w.write_u32(NFS3ERR_INVAL);
            w.write_post_op_attr(Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let attr = match fattr_for_backing(state, &node) {
        Ok(a) => a,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };
    if attr.ftype != NF3LNK {
        w.write_u32(NFS3ERR_INVAL);
        w.write_post_op_attr(Some(&attr));
        return Ok(w.finish_record_mark());
    }

    match fs::read_link(&node.backing_path) {
        Ok(raw_target) => {
            let rewritten = state.vfs.rewrite_readlink(raw_target.as_os_str());
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some(&attr));
            w.write_opaque(rewritten.as_encoded_bytes());
        }
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(Some(&attr));
        }
    }
    Ok(w.finish_record_mark())
}

// 6: READ
fn handle_read(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let offset = r.read_u64()?;
    let count = r.read_u32()?.min(NFS3_RTMAX);

    let resolved = match resolve_handle(state, fh) {
        Ok(n) => n,
        Err(status) => {
            let mut w = XdrWriter::with_capacity(40);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    match resolved {
        ResolvedNode::SyntheticNeverIndex => {
            let attr = state.synthetic_fattr();
            let mut w = XdrWriter::with_capacity(144);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some(&attr));
            w.write_u32(0);
            w.write_bool(true);
            w.write_opaque(&[]);
            Ok(w.finish_record_mark())
        }
        ResolvedNode::Backing(node) => {
            let file = match state.vfs.open_cached_file(node.node_id, false) {
                Ok(f) => f,
                Err(err) => {
                    let attr = fattr_for_backing(state, &node).ok();
                    let mut w = XdrWriter::with_capacity(144);
                    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                    w.write_u32(io_err_to_nfs3(err));
                    w.write_post_op_attr(attr.as_ref());
                    return Ok(w.finish_record_mark());
                }
            };

            let meta = match file.metadata() {
                Ok(m) => m,
                Err(err) => {
                    let mut w = XdrWriter::with_capacity(48);
                    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                    w.write_u32(io_err_to_nfs3(err));
                    w.write_post_op_attr(None);
                    return Ok(w.finish_record_mark());
                }
            };
            if meta.is_dir() {
                let attr = fattr_from_meta(state, node.node_id, &node.backing_path, &meta);
                let mut w = XdrWriter::with_capacity(144);
                w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                w.write_u32(NFS3ERR_ISDIR);
                w.write_post_op_attr(Some(&attr));
                return Ok(w.finish_record_mark());
            }

            let file_size = meta.size();
            let planned_read = if offset >= file_size {
                0usize
            } else {
                (file_size - offset).min(count as u64) as usize
            };

            // Zero-copy read directly into the XDR reply buffer.
            let mut w = XdrWriter::with_capacity(144 + planned_read + 4);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3_OK);

            let attr_start = w.buf.len();
            // Reserve 88 bytes for post_op_attr (bool=1 + 84-byte fattr3).
            w.buf.resize(attr_start + 88, 0);
            let count_pos = w.buf.len();
            w.write_u32(0); // placeholder count
            let eof_pos = w.buf.len();
            w.write_bool(false); // placeholder eof
            let data_len_pos = w.buf.len();
            w.write_u32(0); // placeholder opaque length

            let data_start = w.buf.len();
            w.buf.resize(data_start + planned_read, 0);

            let bytes_read = if planned_read > 0 {
                match read_all_at(&file, &mut w.buf[data_start..data_start + planned_read], offset) {
                    Ok(n) => n,
                    Err(err) => {
                        let attr = fattr_from_meta(state, node.node_id, &node.backing_path, &meta);
                        let mut ew = XdrWriter::with_capacity(144);
                        ew.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                        ew.write_u32(io_err_to_nfs3(err));
                        ew.write_post_op_attr(Some(&attr));
                        return Ok(ew.finish_record_mark());
                    }
                }
            } else {
                0
            };

            w.buf.truncate(data_start + bytes_read);
            let pad = (4 - (bytes_read % 4)) % 4;
            if pad > 0 {
                w.buf.extend_from_slice(&[0u8; 3][..pad]);
            }

            let post_meta = file.metadata().unwrap_or(meta);
            let attr = fattr_from_meta(state, node.node_id, &node.backing_path, &post_meta);
            let eof = bytes_read < count as usize
                || offset.saturating_add(bytes_read as u64) >= attr.size;

            // Backfill post_op_attr, count, eof, and opaque length.
            let mut attr_enc = XdrWriter::with_capacity(88);
            attr_enc.write_post_op_attr(Some(&attr));
            w.buf[attr_start..attr_start + 88].copy_from_slice(&attr_enc.buf[4..92]);
            w.buf[count_pos..count_pos + 4].copy_from_slice(&(bytes_read as u32).to_be_bytes());
            w.buf[eof_pos..eof_pos + 4].copy_from_slice(&u32::from(eof).to_be_bytes());
            w.buf[data_len_pos..data_len_pos + 4]
                .copy_from_slice(&(bytes_read as u32).to_be_bytes());

            Ok(w.finish_record_mark())
        }
    }
}

// 7: WRITE
fn handle_write(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let offset = r.read_u64()?;
    let count = r.read_u32()?;
    let stable = r.read_u32()?;
    let data = r.read_opaque(NFS3_WTMAX as usize)?;

    let mut w = XdrWriter::with_capacity(180);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    if stable > FILE_SYNC {
        w.write_u32(NFS3ERR_INVAL);
        w.write_wcc_data(None, None);
        return Ok(w.finish_record_mark());
    }

    let write_len = (count as usize).min(data.len()).min(NFS3_WTMAX as usize);
    let payload = &data[..write_len];

    let node = match resolve_handle(state, fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_ROFS);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let before_fattr = fs::symlink_metadata(&node.backing_path)
        .ok()
        .filter(|m| VfsCore::backing_key_from_meta(m) == node.backing_key)
        .map(|m| fattr_from_meta(state, node.node_id, &node.backing_path, &m));
    let before_wcc = before_fattr.as_ref().map(WccAttr::from);
    if let Some(ref attr) = before_fattr {
        if attr.ftype == NF3DIR {
            w.write_u32(NFS3ERR_ISDIR);
            w.write_wcc_data(before_wcc.as_ref(), Some(attr));
            return Ok(w.finish_record_mark());
        }
    }

    let needs_sync = stable == DATA_SYNC || stable == FILE_SYNC;
    let write_res = with_writable_file(state, &node, |file| {
        let written = write_all_at(file, payload, offset)?;
        if needs_sync {
            file.sync_data()?;
        }
        Ok(written)
    });

    let after = if matches!(write_res, Err(NFS3ERR_STALE)) {
        None
    } else {
        fattr_for_backing(state, &node).ok()
    };
    match write_res {
        Ok(written) => {
            let committed = if needs_sync { FILE_SYNC } else { UNSTABLE };
            w.write_u32(NFS3_OK);
            w.write_wcc_data(before_wcc.as_ref(), after.as_ref());
            w.write_u32(written as u32);
            w.write_u32(committed);
            w.write_fixed(&state.writeverf);
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(before_wcc.as_ref(), after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// 8: CREATE
fn handle_create(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let create_mode = r.read_u32()?;
    let (sattr, excl_verf) = match create_mode {
        CREATE_UNCHECKED | CREATE_GUARDED => (Some(r.read_sattr3()?), None),
        CREATE_EXCLUSIVE => (None, Some(r.read_fixed::<8>()?)),
        _ => return Err(DecodeError::GarbageArgs),
    };

    let mut w = XdrWriter::with_capacity(280);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &dir_node).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);
    if dir_before_attr.as_ref().is_some_and(|a| a.ftype != NF3DIR) {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let name = match validate_mutating_filename(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if state.vfs.is_synthetic_never_index(dir_node.node_id, name) {
        w.write_u32(NFS3ERR_EXIST);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let (target_path, domain) = match state.vfs.resolve_create_target(dir_node.node_id, name) {
        Ok(pair) => pair,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let mut exclusive_retry = false;
    let create_res: io::Result<()> = match create_mode {
        CREATE_UNCHECKED => OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&target_path)
            .map(|_| ()),
        CREATE_GUARDED => OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target_path)
            .map(|_| ()),
        CREATE_EXCLUSIVE => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target_path)
            {
                Ok(_) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    let verf = excl_verf.expect("exclusive create has verf");
                    if let Ok(existing) = state.vfs.lookup_child(dir_node.node_id, name) {
                        let matched = state
                            .exclusive_verfs
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .peek(&existing.node_id)
                            .is_some_and(|v| *v == verf);
                        if matched {
                            exclusive_retry = true;
                            Ok(())
                        } else {
                            Err(err)
                        }
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
        }
        _ => unreachable!(),
    };

    if let Err(err) = create_res {
        let dir_after = fattr_for_backing(state, &dir_node).ok();
        w.write_u32(io_err_to_nfs3(err));
        w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        return Ok(w.finish_record_mark());
    }

    let node = match state.vfs.register_path(target_path, domain) {
        Ok(n) => n,
        Err(err) => {
            let dir_after = fattr_for_backing(state, &dir_node).ok();
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
            return Ok(w.finish_record_mark());
        }
    };
    state.record_parent(node.node_id, dir_node.node_id);

    if let Some(verf) = excl_verf {
        if !exclusive_retry {
            state
                .exclusive_verfs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .put(node.node_id, verf);
        }
    }

    if let Some(ref attr_req) = sattr {
        if let Err(status) = apply_sattr(state, &node, attr_req, false) {
            let dir_after = fattr_for_backing(state, &dir_node).ok();
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
            return Ok(w.finish_record_mark());
        }
    }

    let fh = state.make_fh(node.node_id, node.generation);
    let obj_attr = fattr_for_backing(state, &node).ok();
    let dir_after = fattr_for_backing(state, &dir_node).ok();

    w.write_u32(NFS3_OK);
    w.write_post_op_fh3(Some(&fh));
    w.write_post_op_attr(obj_attr.as_ref());
    w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
    Ok(w.finish_record_mark())
}

// 9: MKDIR
fn handle_mkdir(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let sattr = r.read_sattr3()?;

    let mut w = XdrWriter::with_capacity(280);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &dir_node).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);
    if dir_before_attr.as_ref().is_some_and(|a| a.ftype != NF3DIR) {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let name = match validate_mutating_filename(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let (target_path, domain) = match state.vfs.resolve_create_target(dir_node.node_id, name) {
        Ok(pair) => pair,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let initial_mode = sattr.mode.unwrap_or(0o755) & 0o7777;
    if let Err(err) = rustix::fs::mkdir(&target_path, Mode::from_raw_mode((initial_mode | 0o700) as _)) {
        let dir_after = fattr_for_backing(state, &dir_node).ok();
        w.write_u32(errno_to_nfs3(err));
        w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        return Ok(w.finish_record_mark());
    }

    let node = match state.vfs.register_path(target_path, domain) {
        Ok(n) => n,
        Err(err) => {
            let dir_after = fattr_for_backing(state, &dir_node).ok();
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
            return Ok(w.finish_record_mark());
        }
    };
    state.record_parent(node.node_id, dir_node.node_id);

    // Apply exact mode (bypassing umask) and timestamps; ignore size on dirs.
    let dir_sattr = Sattr3 {
        size: None,
        ..sattr
    };
    let _ = apply_sattr(state, &node, &dir_sattr, false);

    let fh = state.make_fh(node.node_id, node.generation);
    let obj_attr = fattr_for_backing(state, &node).ok();
    let dir_after = fattr_for_backing(state, &dir_node).ok();

    w.write_u32(NFS3_OK);
    w.write_post_op_fh3(Some(&fh));
    w.write_post_op_attr(obj_attr.as_ref());
    w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
    Ok(w.finish_record_mark())
}

// 10: SYMLINK
fn handle_symlink(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let sattr = r.read_sattr3()?;
    let target_bytes = r.read_opaque(MAX_PATH_BYTES)?;

    let mut w = XdrWriter::with_capacity(280);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &dir_node).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);
    if dir_before_attr.as_ref().is_some_and(|a| a.ftype != NF3DIR) {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let name = match validate_mutating_filename(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if target_bytes.is_empty() || target_bytes.contains(&0) {
        w.write_u32(NFS3ERR_INVAL);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let (link_path, domain) = match state.vfs.resolve_create_target(dir_node.node_id, name) {
        Ok(pair) => pair,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let raw_target = OsStr::from_bytes(target_bytes);
    let rewritten_target = state.vfs.rewrite_symlink_target(raw_target);

    if let Err(err) = rustix::fs::symlink(rewritten_target.as_os_str(), &link_path) {
        let dir_after = fattr_for_backing(state, &dir_node).ok();
        w.write_u32(errno_to_nfs3(err));
        w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        return Ok(w.finish_record_mark());
    }

    let node = match state.vfs.register_path(link_path, domain) {
        Ok(n) => n,
        Err(err) => {
            let dir_after = fattr_for_backing(state, &dir_node).ok();
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
            return Ok(w.finish_record_mark());
        }
    };
    state.record_parent(node.node_id, dir_node.node_id);

    let _ = apply_sattr(state, &node, &sattr, true);

    let fh = state.make_fh(node.node_id, node.generation);
    let obj_attr = fattr_for_backing(state, &node).ok();
    let dir_after = fattr_for_backing(state, &dir_node).ok();

    w.write_u32(NFS3_OK);
    w.write_post_op_fh3(Some(&fh));
    w.write_post_op_attr(obj_attr.as_ref());
    w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
    Ok(w.finish_record_mark())
}

// 11: MKNOD
fn handle_mknod(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let ftype = r.read_u32()?;
    let sattr = match ftype {
        NF3CHR | NF3BLK => {
            let attrs = r.read_sattr3()?;
            let _spec_major = r.read_u32()?;
            let _spec_minor = r.read_u32()?;
            Some(attrs)
        }
        NF3SOCK | NF3FIFO => Some(r.read_sattr3()?),
        NF3REG => {
            if r.remaining() > 0 {
                Some(r.read_sattr3()?)
            } else {
                None
            }
        }
        _ => None,
    };

    let mut w = XdrWriter::with_capacity(280);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &dir_node).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);

    if matches!(ftype, NF3CHR | NF3BLK) {
        w.write_u32(NFS3ERR_NOTSUPP);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }
    if !matches!(ftype, NF3FIFO | NF3SOCK | NF3REG) {
        w.write_u32(NFS3ERR_BADTYPE);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let name = match validate_mutating_filename(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let (target_path, domain) = match state.vfs.resolve_create_target(dir_node.node_id, name) {
        Ok(pair) => pair,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let mode = sattr.and_then(|s| s.mode).unwrap_or(0o644) & 0o7777;
    let create_res: Result<(), u32> = match ftype {
        NF3FIFO => create_fifo(&target_path, mode),
        NF3REG => OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target_path)
            .map(|_| ())
            .map_err(io_err_to_nfs3),
        NF3SOCK => UnixListener::bind(&target_path)
            .map(|_| ())
            .map_err(io_err_to_nfs3),
        _ => Err(NFS3ERR_BADTYPE),
    };

    if let Err(status) = create_res {
        let dir_after = fattr_for_backing(state, &dir_node).ok();
        w.write_u32(status);
        w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        return Ok(w.finish_record_mark());
    }

    let node = match state.vfs.register_path(target_path, domain) {
        Ok(n) => n,
        Err(err) => {
            let dir_after = fattr_for_backing(state, &dir_node).ok();
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
            return Ok(w.finish_record_mark());
        }
    };
    state.record_parent(node.node_id, dir_node.node_id);

    if let Some(ref attr_req) = sattr {
        let _ = apply_sattr(
            state,
            &node,
            &Sattr3 {
                size: if ftype == NF3REG { attr_req.size } else { None },
                ..*attr_req
            },
            false,
        );
    }

    let fh = state.make_fh(node.node_id, node.generation);
    let obj_attr = fattr_for_backing(state, &node).ok();
    let dir_after = fattr_for_backing(state, &dir_node).ok();

    w.write_u32(NFS3_OK);
    w.write_post_op_fh3(Some(&fh));
    w.write_post_op_attr(obj_attr.as_ref());
    w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
    Ok(w.finish_record_mark())
}

#[cfg(not(target_os = "macos"))]
fn create_fifo(path: &Path, mode: u32) -> Result<(), u32> {
    rustix::fs::mkfifoat(CWD, path, Mode::from_raw_mode((mode & 0o7777) as _))
        .map_err(errno_to_nfs3)
}

#[cfg(target_os = "macos")]
fn create_fifo(path: &Path, mode: u32) -> Result<(), u32> {
    use std::process::Command;

    if path.exists() || fs::symlink_metadata(path).is_ok() {
        return Err(NFS3ERR_EXIST);
    }
    let octal = format!("{:04o}", mode & 0o7777);
    let status = Command::new("/usr/bin/mkfifo")
        .arg("-m")
        .arg(&octal)
        .arg("--")
        .arg(path)
        .status()
        .map_err(io_err_to_nfs3)?;
    if status.success() {
        Ok(())
    } else if fs::symlink_metadata(path).is_ok() {
        Err(NFS3ERR_EXIST)
    } else {
        Err(NFS3ERR_IO)
    }
}

// 12: REMOVE
fn handle_remove(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let mut w = XdrWriter::with_capacity(160);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &dir_node).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);

    let name = match validate_mutating_filename(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if state.vfs.is_synthetic_never_index(dir_node.node_id, name) {
        w.write_u32(NFS3ERR_ROFS);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let child = match state.vfs.lookup_child(dir_node.node_id, name) {
        Ok(c) => c,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    state.vfs.invalidate_fd(child.node_id);
    let unlink_res = rustix::fs::unlink(&child.backing_path);
    let dir_after = fattr_for_backing(state, &dir_node).ok();

    match unlink_res {
        Ok(()) => {
            state.parent_map.remove(&child.node_id);
            w.write_u32(NFS3_OK);
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        }
        Err(err) => {
            w.write_u32(errno_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// 13: RMDIR
fn handle_rmdir(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (dir_fh, name_bytes) = r.read_diropargs3()?;
    let mut w = XdrWriter::with_capacity(160);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &dir_node).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);

    let name = match validate_mutating_filename(name_bytes) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if state.vfs.is_synthetic_never_index(dir_node.node_id, name) {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let child = match state.vfs.lookup_child(dir_node.node_id, name) {
        Ok(c) => c,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let rmdir_res = rustix::fs::rmdir(&child.backing_path);
    let dir_after = fattr_for_backing(state, &dir_node).ok();

    match rmdir_res {
        Ok(()) => {
            state.parent_map.remove(&child.node_id);
            w.write_u32(NFS3_OK);
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        }
        Err(err) => {
            w.write_u32(errno_to_nfs3(err));
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// 14: RENAME
fn handle_rename(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let (from_fh, from_name_bytes) = r.read_diropargs3()?;
    let (to_fh, to_name_bytes) = r.read_diropargs3()?;

    let mut w = XdrWriter::with_capacity(280);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let from_dir = match resolve_handle(state, from_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(None, None);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };
    let to_dir = match resolve_handle(state, to_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_wcc_data(None, None);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let from_before_attr = fattr_for_backing(state, &from_dir).ok();
    let from_before = from_before_attr.as_ref().map(WccAttr::from);
    let to_before_attr = fattr_for_backing(state, &to_dir).ok();
    let to_before = to_before_attr.as_ref().map(WccAttr::from);

    let (from_name, to_name) = match (
        validate_mutating_filename(from_name_bytes),
        validate_mutating_filename(to_name_bytes),
    ) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(s), _) | (_, Err(s)) => {
            w.write_u32(s);
            w.write_wcc_data(from_before.as_ref(), from_before_attr.as_ref());
            w.write_wcc_data(to_before.as_ref(), to_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if state.vfs.is_synthetic_never_index(from_dir.node_id, from_name)
        || state.vfs.is_synthetic_never_index(to_dir.node_id, to_name)
    {
        w.write_u32(NFS3ERR_ROFS);
        w.write_wcc_data(from_before.as_ref(), from_before_attr.as_ref());
        w.write_wcc_data(to_before.as_ref(), to_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let (src_path, dst_path, domain) = match state.vfs.resolve_rename_or_link_pair(
        from_dir.node_id,
        from_name,
        to_dir.node_id,
        to_name,
    ) {
        Ok(triple) => triple,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(from_before.as_ref(), from_before_attr.as_ref());
            w.write_wcc_data(to_before.as_ref(), to_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    let src_meta = match fs::symlink_metadata(&src_path) {
        Ok(m) => m,
        Err(err) => {
            w.write_u32(io_err_to_nfs3(err));
            w.write_wcc_data(from_before.as_ref(), from_before_attr.as_ref());
            w.write_wcc_data(to_before.as_ref(), to_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };
    let src_key = VfsCore::backing_key_from_meta(&src_meta);
    let src_node_id = state
        .vfs
        .lookup_child(from_dir.node_id, from_name)
        .ok()
        .map(|n| n.node_id);

    // If an existing destination entry is being overwritten, invalidate its cached FD.
    if let Ok(existing_dst) = state.vfs.lookup_child(to_dir.node_id, to_name) {
        if src_node_id != Some(existing_dst.node_id) {
            state.vfs.invalidate_fd(existing_dst.node_id);
        }
    }

    let rename_res = rustix::fs::rename(&src_path, &dst_path);
    if let Ok(()) = rename_res {
        state.vfs.update_path_after_rename(src_key, domain, dst_path);
        if let Some(nid) = src_node_id {
            state.record_parent(nid, to_dir.node_id);
        }
    }

    let from_after = fattr_for_backing(state, &from_dir).ok();
    let to_after = fattr_for_backing(state, &to_dir).ok();

    match rename_res {
        Ok(()) => {
            w.write_u32(NFS3_OK);
            w.write_wcc_data(from_before.as_ref(), from_after.as_ref());
            w.write_wcc_data(to_before.as_ref(), to_after.as_ref());
        }
        Err(err) => {
            w.write_u32(errno_to_nfs3(err));
            w.write_wcc_data(from_before.as_ref(), from_after.as_ref());
            w.write_wcc_data(to_before.as_ref(), to_after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// 15: LINK
fn handle_link(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let file_fh = r.read_fh3()?;
    let (link_dir_fh, link_name_bytes) = r.read_diropargs3()?;

    let mut w = XdrWriter::with_capacity(260);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let file_node = match resolve_handle(state, file_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            w.write_u32(NFS3ERR_ROFS);
            w.write_post_op_attr(Some(&attr));
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let link_dir = match resolve_handle(state, link_dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let file_attr = fattr_for_backing(state, &file_node).ok();
            let dir_attr = state.synthetic_fattr();
            let dir_before = WccAttr::from(&dir_attr);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_post_op_attr(file_attr.as_ref());
            w.write_wcc_data(Some(&dir_before), Some(&dir_attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            let file_attr = fattr_for_backing(state, &file_node).ok();
            w.write_u32(status);
            w.write_post_op_attr(file_attr.as_ref());
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_before_attr = fattr_for_backing(state, &link_dir).ok();
    let dir_before = dir_before_attr.as_ref().map(WccAttr::from);

    let name = match validate_mutating_filename(link_name_bytes) {
        Ok(n) => n,
        Err(status) => {
            let file_attr = fattr_for_backing(state, &file_node).ok();
            w.write_u32(status);
            w.write_post_op_attr(file_attr.as_ref());
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if state.vfs.is_synthetic_never_index(link_dir.node_id, name) {
        let file_attr = fattr_for_backing(state, &file_node).ok();
        w.write_u32(NFS3ERR_EXIST);
        w.write_post_op_attr(file_attr.as_ref());
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let (target_path, target_domain): (PathBuf, BackingDomain) =
        match state.vfs.resolve_create_target(link_dir.node_id, name) {
        Ok(pair) => pair,
        Err(err) => {
            let file_attr = fattr_for_backing(state, &file_node).ok();
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(file_attr.as_ref());
            w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
            return Ok(w.finish_record_mark());
        }
    };

    if file_node.domain != target_domain {
        let file_attr = fattr_for_backing(state, &file_node).ok();
        w.write_u32(NFS3ERR_XDEV);
        w.write_post_op_attr(file_attr.as_ref());
        w.write_wcc_data(dir_before.as_ref(), dir_before_attr.as_ref());
        return Ok(w.finish_record_mark());
    }

    let link_res = rustix::fs::linkat(
        CWD,
        &file_node.backing_path,
        CWD,
        &target_path,
        AtFlags::empty(),
    );
    let file_attr = fattr_for_backing(state, &file_node).ok();
    let dir_after = fattr_for_backing(state, &link_dir).ok();

    match link_res {
        Ok(()) => {
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(file_attr.as_ref());
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        }
        Err(err) => {
            w.write_u32(errno_to_nfs3(err));
            w.write_post_op_attr(file_attr.as_ref());
            w.write_wcc_data(dir_before.as_ref(), dir_after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

/// Derives a deterministic non-zero 8-byte RFC 1813 `cookieverf` bound to the
/// directory's current `mtime` so evicted snapshots detect directory mutations
/// and return `NFS3ERR_BAD_COOKIE` instead of silently shifting offsets.
fn cookieverf_from_mtime(mtime: NfsTime3) -> [u8; 8] {
    let mut verf = [0u8; 8];
    verf[0..4].copy_from_slice(&mtime.seconds.to_be_bytes());
    verf[4..8].copy_from_slice(&mtime.nseconds.to_be_bytes());
    if verf == [0u8; 8] {
        verf[7] = 1;
    }
    verf
}

// 16: READDIR & 17: READDIRPLUS shared snapshot builder
fn get_or_build_dir_snapshot(
    state: &NfsServerState,
    dir_node: &NodeEntry,
    dir_attr: &Fattr3,
    cookie: u64,
    in_cookieverf: [u8; 8],
) -> Result<(Arc<Vec<DirSnapshotEntry>>, [u8; 8]), u32> {
    let current_verf = cookieverf_from_mtime(dir_attr.mtime);

    if cookie != 0 {
        if in_cookieverf == [0u8; 8] {
            return Err(NFS3ERR_BAD_COOKIE);
        }
        let mut cache = state
            .dir_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(snap) = cache.get(&(dir_node.node_id, in_cookieverf)) {
            return Ok((Arc::clone(snap), in_cookieverf));
        }
        drop(cache);

        // Snapshot is no longer cached: if directory mtime changed since
        // `in_cookieverf` was issued, return NFS3ERR_BAD_COOKIE per RFC 1813.
        if in_cookieverf != current_verf {
            return Err(NFS3ERR_BAD_COOKIE);
        }
    }

    let snap = Arc::new(build_dir_snapshot(state, dir_node, dir_attr)?);
    let verf = if cookie == 0 {
        current_verf
    } else {
        in_cookieverf
    };

    let mut cache = state
        .dir_snapshots
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    cache.put((dir_node.node_id, verf), Arc::clone(&snap));
    Ok((snap, verf))
}

fn build_dir_snapshot(
    state: &NfsServerState,
    dir_node: &NodeEntry,
    dir_attr: &Fattr3,
) -> Result<Vec<DirSnapshotEntry>, u32> {
    let mut entries = Vec::new();
    let mut seen_names: HashSet<OsString> = HashSet::new();

    // 1. "."
    let self_fh = state.make_fh(dir_node.node_id, dir_node.generation);
    entries.push(DirSnapshotEntry {
        name: b".".to_vec(),
        fileid: dir_node.node_id,
        fh: Some(self_fh),
        attr: Some(*dir_attr),
    });

    // 2. ".."
    let parent_node = resolve_parent_node(state, dir_node);
    let parent_fh = state.make_fh(parent_node.node_id, parent_node.generation);
    let parent_attr = if parent_node.node_id == dir_node.node_id {
        Some(*dir_attr)
    } else {
        fattr_for_backing(state, &parent_node).ok()
    };
    entries.push(DirSnapshotEntry {
        name: b"..".to_vec(),
        fileid: parent_node.node_id,
        fh: Some(parent_fh),
        attr: parent_attr,
    });

    seen_names.insert(OsString::from("."));
    seen_names.insert(OsString::from(".."));

    let mut body_entries = Vec::new();

    // 3. Synthetic root entries (`.metadata_never_index` + root overlay dirs)
    if dir_node.node_id == ROOT_NODE_ID {
        if state.vfs.synthesize_metadata_never_index() {
            let never_idx_os = OsString::from(METADATA_NEVER_INDEX_NAME);
            if seen_names.insert(never_idx_os) {
                body_entries.push(DirSnapshotEntry {
                    name: METADATA_NEVER_INDEX_NAME.as_bytes().to_vec(),
                    fileid: SYNTHETIC_NEVER_INDEX_NODE_ID,
                    fh: Some(state.synthetic_fh()),
                    attr: Some(state.synthetic_fattr()),
                });
            }
        }

        for overlay_name in state.vfs.synthetic_root_overlay_names() {
            if !seen_names.insert(overlay_name.clone()) {
                continue;
            }
            if let Ok(child) = state
                .vfs
                .lookup_child(ROOT_NODE_ID, overlay_name.as_os_str())
            {
                state.record_parent(child.node_id, ROOT_NODE_ID);
                let fh = state.make_fh(child.node_id, child.generation);
                let attr = fattr_for_backing(state, &child).ok();
                body_entries.push(DirSnapshotEntry {
                    name: overlay_name.as_os_str().as_bytes().to_vec(),
                    fileid: child.node_id,
                    fh: Some(fh),
                    attr,
                });
            }
        }
    }

    // 4. Real directory entries from backing directory (filtering hidden entries)
    let read_dir = fs::read_dir(&dir_node.backing_path).map_err(io_err_to_nfs3)?;
    for item in read_dir {
        let Ok(de) = item else {
            continue;
        };
        let name = de.file_name();
        if !seen_names.insert(name.clone()) {
            continue;
        }
        let child_path = dir_node.backing_path.join(&name);
        let Ok(meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        let key: BackingKey = VfsCore::backing_key_from_meta(&meta);
        if state
            .vfs
            .is_hidden_child(dir_node.node_id, name.as_os_str(), &child_path, Some(key))
        {
            continue;
        }
        let Ok(child_node) = state
            .vfs
            .register_path_with_meta(child_path.clone(), dir_node.domain, &meta)
        else {
            continue;
        };
        state.record_parent(child_node.node_id, dir_node.node_id);
        let fh = state.make_fh(child_node.node_id, child_node.generation);
        let attr = fattr_from_meta(state, child_node.node_id, &child_path, &meta);
        body_entries.push(DirSnapshotEntry {
            name: name.into_vec(),
            fileid: child_node.node_id,
            fh: Some(fh),
            attr: Some(attr),
        });
    }

    // Deterministic sort after "." and ".." keeps pagination rock-solid even
    // across snapshot LRU eviction when the directory mtime is unchanged.
    body_entries.sort_by(|a, b| a.name.cmp(&b.name));
    entries.extend(body_entries);
    Ok(entries)
}

// 16: READDIR
fn handle_readdir(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let dir_fh = r.read_fh3()?;
    let cookie = r.read_u64()?;
    let in_cookieverf = r.read_fixed::<8>()?;
    let count = r.read_u32()? as usize;

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let mut w = XdrWriter::with_capacity(144);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_post_op_attr(Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            let mut w = XdrWriter::with_capacity(40);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_attr = match fattr_for_backing(state, &dir_node) {
        Ok(a) => a,
        Err(err) => {
            let mut w = XdrWriter::with_capacity(40);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };
    if dir_attr.ftype != NF3DIR {
        let mut w = XdrWriter::with_capacity(144);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    // RFC 1813 READDIR3resok overhead: status(4) + post_op_attr(88) + cookieverf(8)
    // + end_of_list(4) + eof(4) = 108 bytes.
    const READDIR_OVERHEAD: usize = 108;
    if count < READDIR_OVERHEAD {
        let mut w = XdrWriter::with_capacity(144);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        w.write_u32(NFS3ERR_TOOSMALL);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    let (snapshot, out_cookieverf) =
        match get_or_build_dir_snapshot(state, &dir_node, &dir_attr, cookie, in_cookieverf) {
            Ok(pair) => pair,
            Err(status) => {
                let mut w = XdrWriter::with_capacity(144);
                w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                w.write_u32(status);
                w.write_post_op_attr(Some(&dir_attr));
                return Ok(w.finish_record_mark());
            }
        };

    let start_idx = (cookie as usize).min(snapshot.len());
    let mut used_bytes = READDIR_OVERHEAD;
    let mut end_idx = start_idx;

    for entry in &snapshot[start_idx..] {
        // entry3: follows(4) + fileid(8) + name_len(4) + padded_name + cookie(8)
        let entry_bytes = 24 + xdr_pad_len(entry.name.len());
        if used_bytes + entry_bytes > count {
            break;
        }
        used_bytes += entry_bytes;
        end_idx += 1;
    }

    if end_idx == start_idx && start_idx < snapshot.len() {
        let mut w = XdrWriter::with_capacity(144);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        w.write_u32(NFS3ERR_TOOSMALL);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    let eof = end_idx >= snapshot.len();
    let mut w = XdrWriter::with_capacity(used_bytes + 32);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(Some(&dir_attr));
    w.write_fixed(&out_cookieverf);

    for (offset, entry) in snapshot[start_idx..end_idx].iter().enumerate() {
        let next_cookie = (start_idx + offset + 1) as u64;
        w.write_bool(true);
        w.write_u64(entry.fileid);
        w.write_opaque(&entry.name);
        w.write_u64(next_cookie);
    }
    w.write_bool(false);
    w.write_bool(eof);

    Ok(w.finish_record_mark())
}

// 17: READDIRPLUS
fn handle_readdirplus(
    state: &NfsServerState,
    xid: u32,
    r: &mut XdrReader<'_>,
) -> Result<Vec<u8>, DecodeError> {
    let dir_fh = r.read_fh3()?;
    let cookie = r.read_u64()?;
    let in_cookieverf = r.read_fixed::<8>()?;
    let dircount = r.read_u32()? as usize;
    let maxcount = (r.read_u32()? as usize).min(NFS3_RTMAX as usize);

    let dir_node = match resolve_handle(state, dir_fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let mut w = XdrWriter::with_capacity(144);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3ERR_NOTDIR);
            w.write_post_op_attr(Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            let mut w = XdrWriter::with_capacity(40);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let dir_attr = match fattr_for_backing(state, &dir_node) {
        Ok(a) => a,
        Err(err) => {
            let mut w = XdrWriter::with_capacity(40);
            w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
            w.write_u32(io_err_to_nfs3(err));
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };
    if dir_attr.ftype != NF3DIR {
        let mut w = XdrWriter::with_capacity(144);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    const READDIRPLUS_OVERHEAD: usize = 108;
    if maxcount < READDIRPLUS_OVERHEAD {
        let mut w = XdrWriter::with_capacity(144);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        w.write_u32(NFS3ERR_TOOSMALL);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    let (snapshot, out_cookieverf) =
        match get_or_build_dir_snapshot(state, &dir_node, &dir_attr, cookie, in_cookieverf) {
            Ok(pair) => pair,
            Err(status) => {
                let mut w = XdrWriter::with_capacity(144);
                w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
                w.write_u32(status);
                w.write_post_op_attr(Some(&dir_attr));
                return Ok(w.finish_record_mark());
            }
        };

    let start_idx = (cookie as usize).min(snapshot.len());
    let mut total_bytes = READDIRPLUS_OVERHEAD;
    let mut dir_bytes = 0usize;
    let mut end_idx = start_idx;

    for entry in &snapshot[start_idx..] {
        let dir_info_bytes = 24 + xdr_pad_len(entry.name.len());
        let attr_bytes = if entry.attr.is_some() { 88 } else { 4 };
        let fh_bytes = if entry.fh.is_some() { 4 + 4 + OUR_FHSIZE } else { 4 };
        let entry_total_bytes = dir_info_bytes + attr_bytes + fh_bytes;

        if total_bytes + entry_total_bytes > maxcount {
            break;
        }
        if end_idx > start_idx && dircount > 0 && dir_bytes + dir_info_bytes > dircount {
            break;
        }
        total_bytes += entry_total_bytes;
        dir_bytes += dir_info_bytes;
        end_idx += 1;
    }

    if end_idx == start_idx && start_idx < snapshot.len() {
        let mut w = XdrWriter::with_capacity(144);
        w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
        w.write_u32(NFS3ERR_TOOSMALL);
        w.write_post_op_attr(Some(&dir_attr));
        return Ok(w.finish_record_mark());
    }

    let eof = end_idx >= snapshot.len();
    let mut w = XdrWriter::with_capacity(total_bytes + 32);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(Some(&dir_attr));
    w.write_fixed(&out_cookieverf);

    for (offset, entry) in snapshot[start_idx..end_idx].iter().enumerate() {
        let next_cookie = (start_idx + offset + 1) as u64;
        w.write_bool(true);
        w.write_u64(entry.fileid);
        w.write_opaque(&entry.name);
        w.write_u64(next_cookie);
        w.write_post_op_attr(entry.attr.as_ref());
        w.write_post_op_fh3(entry.fh.as_ref());
    }
    w.write_bool(false);
    w.write_bool(eof);

    Ok(w.finish_record_mark())
}

// 18: FSSTAT
fn handle_fsstat(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let mut w = XdrWriter::with_capacity(192);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let resolved = match resolve_handle(state, fh) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let (attr, stat_path) = match &resolved {
        ResolvedNode::SyntheticNeverIndex => {
            let root = state.vfs.root_node();
            (Some(state.synthetic_fattr()), root.backing_path)
        }
        ResolvedNode::Backing(node) => (
            fattr_for_backing(state, node).ok(),
            node.backing_path.clone(),
        ),
    };

    match rustix::fs::statvfs(&stat_path) {
        Ok(stv) => {
            let unit = if stv.f_frsize > 0 {
                stv.f_frsize
            } else {
                stv.f_bsize.max(4096)
            };
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(attr.as_ref());
            w.write_u64(stv.f_blocks.saturating_mul(unit));
            w.write_u64(stv.f_bfree.saturating_mul(unit));
            w.write_u64(stv.f_bavail.saturating_mul(unit));
            w.write_u64(stv.f_files);
            w.write_u64(stv.f_ffree);
            w.write_u64(stv.f_favail);
            w.write_u32(0); // invarsec
        }
        Err(err) => {
            w.write_u32(errno_to_nfs3(err));
            w.write_post_op_attr(attr.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// 19: FSINFO
fn handle_fsinfo(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let mut w = XdrWriter::with_capacity(192);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let resolved = match resolve_handle(state, fh) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let attr = fattr_for_resolved(state, &resolved).ok();
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(attr.as_ref());
    w.write_u32(NFS3_RTMAX);
    w.write_u32(NFS3_RTPREF);
    w.write_u32(NFS3_RTMULT);
    w.write_u32(NFS3_WTMAX);
    w.write_u32(NFS3_WTPREF);
    w.write_u32(NFS3_WTMULT);
    w.write_u32(NFS3_DTPREF);
    w.write_u64(u64::MAX);
    w.write_u32(0); // time_delta.seconds
    w.write_u32(1); // time_delta.nseconds
    w.write_u32(FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
    Ok(w.finish_record_mark())
}

// 20: PATHCONF
fn handle_pathconf(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let mut w = XdrWriter::with_capacity(160);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let resolved = match resolve_handle(state, fh) {
        Ok(n) => n,
        Err(status) => {
            w.write_u32(status);
            w.write_post_op_attr(None);
            return Ok(w.finish_record_mark());
        }
    };

    let attr = fattr_for_resolved(state, &resolved).ok();
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(attr.as_ref());
    w.write_u32(32_767); // linkmax
    w.write_u32(255); // name_max
    w.write_bool(true); // no_trunc
    w.write_bool(true); // chown_restricted
    w.write_bool(false); // case_insensitive
    w.write_bool(true); // case_preserving
    Ok(w.finish_record_mark())
}

// 21: COMMIT
fn handle_commit(state: &NfsServerState, xid: u32, r: &mut XdrReader<'_>) -> Result<Vec<u8>, DecodeError> {
    let fh = r.read_fh3()?;
    let _offset = r.read_u64()?;
    let _count = r.read_u32()?;

    let mut w = XdrWriter::with_capacity(176);
    w.write_rpc_accepted_header(xid, ACCEPT_SUCCESS);

    let node = match resolve_handle(state, fh) {
        Ok(ResolvedNode::Backing(n)) => n,
        Ok(ResolvedNode::SyntheticNeverIndex) => {
            let attr = state.synthetic_fattr();
            let before = WccAttr::from(&attr);
            w.write_u32(NFS3ERR_ROFS);
            w.write_wcc_data(Some(&before), Some(&attr));
            return Ok(w.finish_record_mark());
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(None, None);
            return Ok(w.finish_record_mark());
        }
    };

    let before_fattr = fattr_for_backing(state, &node).ok();
    let before_wcc = before_fattr.as_ref().map(WccAttr::from);

    // Prefer already-cached writable FD; fall back to read-only FD for 0444 files.
    let file_res = state
        .vfs
        .open_cached_file(node.node_id, true)
        .or_else(|_| state.vfs.open_cached_file(node.node_id, false));

    let sync_res = match file_res {
        Ok(file) => file.sync_data().map_err(io_err_to_nfs3),
        Err(err) => Err(io_err_to_nfs3(err)),
    };

    let after = fattr_for_backing(state, &node).ok();
    match sync_res {
        Ok(()) => {
            w.write_u32(NFS3_OK);
            w.write_wcc_data(before_wcc.as_ref(), after.as_ref());
            w.write_fixed(&state.writeverf);
        }
        Err(status) => {
            w.write_u32(status);
            w.write_wcc_data(before_wcc.as_ref(), after.as_ref());
        }
    }
    Ok(w.finish_record_mark())
}

// ---------------------------------------------------------------------------
// Comprehensive Loopback ONC-RPC Integration Tests (Linux + macOS)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use tempfile::TempDir;

    /// Minimal XDR RPC test client speaking framed ONC-RPC v2 over loopback TCP.
    struct RpcTestClient {
        stream: TcpStream,
        uid: u32,
        gid: u32,
        next_xid: u32,
    }

    impl RpcTestClient {
        fn connect(port: u16, uid: u32, gid: u32) -> Self {
            let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect NFSv3 server");
            stream.set_nodelay(true).expect("set TCP_NODELAY");
            Self {
                stream,
                uid,
                gid,
                next_xid: 100,
            }
        }

        fn next_xid(&mut self) -> u32 {
            let xid = self.next_xid;
            self.next_xid += 1;
            xid
        }

        fn encode_call_with_xid(
            xid: u32,
            prog: u32,
            vers: u32,
            proc_num: u32,
            auth_sys: Option<(u32, u32)>,
            args: &[u8],
        ) -> Vec<u8> {
            let mut w = XdrWriter::with_capacity(128 + args.len());
            w.write_u32(xid);
            w.write_u32(MSG_CALL);
            w.write_u32(RPC_VERSION);
            w.write_u32(prog);
            w.write_u32(vers);
            w.write_u32(proc_num);

            match auth_sys {
                Some((uid, gid)) => {
                    let mut body = XdrWriter::with_capacity(48);
                    body.write_u32(0); // stamp
                    body.write_opaque(b"localhost");
                    body.write_u32(uid);
                    body.write_u32(gid);
                    body.write_u32(0); // empty aux gids
                    w.write_u32(AUTH_SYS);
                    w.write_opaque(&body.buf[4..]);
                }
                None => {
                    w.write_u32(AUTH_NONE);
                    w.write_u32(0);
                }
            }
            // AUTH_NONE verifier
            w.write_u32(AUTH_NONE);
            w.write_u32(0);
            w.write_raw(args);
            w.finish_record_mark()
        }

        fn call(
            &mut self,
            prog: u32,
            vers: u32,
            proc_num: u32,
            auth_sys: Option<(u32, u32)>,
            args: &[u8],
        ) -> (u32, Vec<u8>) {
            let xid = self.next_xid();
            let frame = Self::encode_call_with_xid(xid, prog, vers, proc_num, auth_sys, args);
            self.stream.write_all(&frame).expect("write RPC call");
            let reply = read_rpc_record(&mut self.stream)
                .expect("read RPC reply")
                .expect("non-EOF reply");
            (xid, reply)
        }

        fn call_nfs(&mut self, proc_num: u32, args: &[u8]) -> Vec<u8> {
            let (xid, reply) = self.call(
                NFS_PROGRAM,
                NFS_VERSION,
                proc_num,
                Some((self.uid, self.gid)),
                args,
            );
            let mut r = XdrReader::new(&reply);
            assert_eq!(r.read_u32().ok(), Some(xid));
            assert_eq!(r.read_u32().ok(), Some(MSG_REPLY));
            assert_eq!(r.read_u32().ok(), Some(REPLY_MSG_ACCEPTED));
            let _verf_flavor = r.read_u32().expect("verf flavor");
            let _verf_body = r.read_opaque(400).expect("verf body");
            assert_eq!(r.read_u32().ok(), Some(ACCEPT_SUCCESS));
            reply[r.pos..].to_vec()
        }

        fn call_mount(&mut self, proc_num: u32, args: &[u8]) -> Vec<u8> {
            let (xid, reply) = self.call(
                MOUNT_PROGRAM,
                MOUNT_VERSION,
                proc_num,
                Some((self.uid, self.gid)),
                args,
            );
            let mut r = XdrReader::new(&reply);
            assert_eq!(r.read_u32().ok(), Some(xid));
            assert_eq!(r.read_u32().ok(), Some(MSG_REPLY));
            assert_eq!(r.read_u32().ok(), Some(REPLY_MSG_ACCEPTED));
            let _verf_flavor = r.read_u32().expect("verf flavor");
            let _verf_body = r.read_opaque(400).expect("verf body");
            assert_eq!(r.read_u32().ok(), Some(ACCEPT_SUCCESS));
            reply[r.pos..].to_vec()
        }

        fn mount(&mut self, export_path: &str) -> Result<Vec<u8>, u32> {
            let mut args = XdrWriter::with_capacity(64);
            args.write_opaque(export_path.as_bytes());
            let body = self.call_mount(MOUNTPROC3_MNT, &args.buf[4..]);
            let mut r = XdrReader::new(&body);
            let status = r.read_u32().expect("mnt status");
            if status != MNT3_OK {
                return Err(status);
            }
            let fh = r.read_opaque(NFS3_FHSIZE).expect("root fh").to_vec();
            Ok(fh)
        }

        fn lookup(&mut self, dir_fh: &[u8], name: &str) -> Result<(Vec<u8>, u32, u64), u32> {
            let mut args = XdrWriter::with_capacity(128);
            args.write_opaque(dir_fh);
            args.write_opaque(name.as_bytes());
            let body = self.call_nfs(NFSPROC3_LOOKUP, &args.buf[4..]);
            let mut r = XdrReader::new(&body);
            let status = r.read_u32().expect("lookup status");
            if status != NFS3_OK {
                return Err(status);
            }
            let fh = r.read_opaque(NFS3_FHSIZE).expect("child fh").to_vec();
            let has_attr = r.read_bool().expect("has_attr");
            assert!(has_attr);
            let (ftype, _mode, size) = decode_fattr_summary(&mut r);
            Ok((fh, ftype, size))
        }
    }

    fn decode_fattr_summary(r: &mut XdrReader<'_>) -> (u32, u32, u64) {
        let ftype = r.read_u32().expect("ftype");
        let mode = r.read_u32().expect("mode");
        let _nlink = r.read_u32().expect("nlink");
        let _uid = r.read_u32().expect("uid");
        let _gid = r.read_u32().expect("gid");
        let size = r.read_u64().expect("size");
        let _used = r.read_u64().expect("used");
        let _rdev1 = r.read_u32().expect("rdev1");
        let _rdev2 = r.read_u32().expect("rdev2");
        let _fsid = r.read_u64().expect("fsid");
        let _fileid = r.read_u64().expect("fileid");
        let _atime = r.read_nfstime3().expect("atime");
        let _mtime = r.read_nfstime3().expect("mtime");
        let _ctime = r.read_nfstime3().expect("ctime");
        (ftype, mode, size)
    }

    fn skip_post_op_attr(r: &mut XdrReader<'_>) {
        if r.read_bool().expect("post_op_attr flag") {
            let _ = decode_fattr_summary(r);
        }
    }

    fn skip_wcc_data(r: &mut XdrReader<'_>) {
        if r.read_bool().expect("pre_op_attr flag") {
            let _size = r.read_u64().expect("wcc size");
            let _mtime = r.read_nfstime3().expect("wcc mtime");
            let _ctime = r.read_nfstime3().expect("wcc ctime");
        }
        skip_post_op_attr(r);
    }

    fn write_sattr_mode(w: &mut XdrWriter, mode: Option<u32>) {
        match mode {
            Some(m) => {
                w.write_bool(true);
                w.write_u32(m);
            }
            None => w.write_bool(false),
        }
        w.write_bool(false); // uid
        w.write_bool(false); // gid
        w.write_bool(false); // size
        w.write_u32(DONT_CHANGE); // atime
        w.write_u32(DONT_CHANGE); // mtime
    }

    fn start_test_server() -> (TempDir, PathBuf, NfsServerHandle, u32, u32) {
        use crate::projection::ProjectionTable;
        use crate::vfs_core::{RootOverlayMode, VfsCoreConfig};

        let tmp = TempDir::new().expect("tempdir");
        let home_raw = tmp.path().join("home");
        let berth_hidden = home_raw.join(".berth");
        let cage_home = tmp.path().join("cage");
        fs::create_dir_all(&berth_hidden).expect("create home + .berth");
        fs::create_dir_all(cage_home.join(".claude")).expect("create cage .claude");
        fs::write(home_raw.join("hello.txt"), b"hello nfsv3\n").expect("seed file");
        fs::write(berth_hidden.join("secret.txt"), b"top secret").expect("seed hidden");
        fs::write(cage_home.join(".claude/settings.json"), b"{\"ok\":true}")
            .expect("seed cage settings");

        let home = fs::canonicalize(&home_raw).expect("canonicalize home");
        let hidden_canon = home.join(".berth");
        let projection = Arc::new(ProjectionTable::for_linux(home.clone(), vec![]));
        let vfs = Arc::new(
            VfsCore::new(VfsCoreConfig {
                backing_root: home.clone(),
                projection,
                overlay_mode: RootOverlayMode::RedirectToCage(cage_home),
                hidden_host_paths: vec![hidden_canon],
                synthesize_metadata_never_index: true,
                fd_cache_capacity: 16,
            })
            .expect("create VfsCore"),
        );

        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let server = NfsServerHandle::start(NfsServerConfig {
            vfs,
            owner_uid: uid,
            owner_gid: gid,
            max_inflight_rpcs: 64,
            max_inflight_bytes: 16 * 1024 * 1024,
            worker_threads: 4,
        })
        .expect("start NFSv3 server");
        (tmp, home, server, uid, gid)
    }

    #[test]
    fn nfsv3_mount_oneshot_fsinfo_and_lookup_hiding() {
        let (_tmp, _home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        assert!(export.starts_with('/') && export.len() == 33);

        let mut client = RpcTestClient::connect(server.port(), uid, gid);

        // MOUNTv3 EXPORT & DUMP must return empty lists so secret export path is never disclosed.
        let export_body = client.call_mount(MOUNTPROC3_EXPORT, &[]);
        assert_eq!(XdrReader::new(&export_body).read_bool().ok(), Some(false));
        let dump_body = client.call_mount(MOUNTPROC3_DUMP, &[]);
        assert_eq!(XdrReader::new(&dump_body).read_bool().ok(), Some(false));

        // Wrong export path rejected.
        assert_eq!(client.mount("/wrong"), Err(MNT3ERR_ACCES));

        // First valid mount succeeds and returns a 24-byte root handle.
        let root_fh = client.mount(&export).expect("first mount succeeds");
        assert_eq!(root_fh.len(), OUR_FHSIZE);

        // Second mount with the same export path is rejected (one-shot!).
        assert_eq!(client.mount(&export), Err(MNT3ERR_ACCES));

        // AUTH_NONE allowed on NFSv3 NULL ping, rejected with NFS3ERR_ACCES on GETATTR.
        let (null_xid, null_rep) = client.call(NFS_PROGRAM, NFS_VERSION, NFSPROC3_NULL, None, &[]);
        let mut nr = XdrReader::new(&null_rep);
        assert_eq!(nr.read_u32().ok(), Some(null_xid));
        assert_eq!(nr.read_u32().ok(), Some(MSG_REPLY));
        assert_eq!(nr.read_u32().ok(), Some(REPLY_MSG_ACCEPTED));

        let mut getattr_args = XdrWriter::with_capacity(32);
        getattr_args.write_opaque(&root_fh);
        let (_, none_rep) = client.call(
            NFS_PROGRAM,
            NFS_VERSION,
            NFSPROC3_GETATTR,
            None,
            &getattr_args.buf[4..],
        );
        let mut anr = XdrReader::new(&none_rep);
        let _ = anr.read_u32();
        let _ = anr.read_u32();
        let _ = anr.read_u32();
        let _ = anr.read_u32();
        let _ = anr.read_opaque(400);
        assert_eq!(anr.read_u32().ok(), Some(ACCEPT_SUCCESS));
        assert_eq!(anr.read_u32().ok(), Some(NFS3ERR_ACCES));

        // Wrong UID rejected with NFS3ERR_ACCES.
        let mut bad_client = RpcTestClient::connect(server.port(), uid.saturating_add(12345), gid);
        let bad_reply = bad_client.call_nfs(NFSPROC3_GETATTR, &getattr_args.buf[4..]);
        let mut br = XdrReader::new(&bad_reply);
        assert_eq!(br.read_u32().ok(), Some(NFS3ERR_ACCES));

        // FSINFO advertises exact 1 MiB transfer sizes and expected capability flags.
        let mut fsinfo_args = XdrWriter::with_capacity(32);
        fsinfo_args.write_opaque(&root_fh);
        let fsinfo_body = client.call_nfs(NFSPROC3_FSINFO, &fsinfo_args.buf[4..]);
        let mut fr = XdrReader::new(&fsinfo_body);
        assert_eq!(fr.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut fr);
        assert_eq!(fr.read_u32().ok(), Some(1_048_576)); // rtmax
        assert_eq!(fr.read_u32().ok(), Some(1_048_576)); // rtpref
        assert_eq!(fr.read_u32().ok(), Some(4096)); // rtmult
        assert_eq!(fr.read_u32().ok(), Some(1_048_576)); // wtmax
        assert_eq!(fr.read_u32().ok(), Some(1_048_576)); // wtpref
        assert_eq!(fr.read_u32().ok(), Some(4096)); // wtmult
        assert_eq!(fr.read_u32().ok(), Some(262_144)); // dtpref
        assert_eq!(fr.read_u64().ok(), Some(u64::MAX)); // maxfilesize
        let _td = fr.read_nfstime3().expect("time_delta");
        assert_eq!(
            fr.read_u32().ok(),
            Some(FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME)
        );

        // FSSTAT & PATHCONF succeed on root.
        let fsstat_body = client.call_nfs(NFSPROC3_FSSTAT, &fsinfo_args.buf[4..]);
        assert_eq!(XdrReader::new(&fsstat_body).read_u32().ok(), Some(NFS3_OK));
        let pathconf_body = client.call_nfs(NFSPROC3_PATHCONF, &fsinfo_args.buf[4..]);
        assert_eq!(XdrReader::new(&pathconf_body).read_u32().ok(), Some(NFS3_OK));

        // LOOKUP normal file succeeds.
        let (_hello_fh, ftype, size) = client.lookup(&root_fh, "hello.txt").expect("lookup hello");
        assert_eq!(ftype, NF3REG);
        assert_eq!(size, 12);

        // LOOKUP hidden `.berth` directory returns NFS3ERR_NOENT.
        assert_eq!(client.lookup(&root_fh, ".berth"), Err(NFS3ERR_NOENT));

        // LOOKUP synthetic `.metadata_never_index` succeeds and READ returns empty EOF.
        let (synth_fh, synth_type, synth_size) = client
            .lookup(&root_fh, METADATA_NEVER_INDEX_NAME)
            .expect("lookup synthetic .metadata_never_index");
        assert_eq!(synth_fh.len(), OUR_FHSIZE);
        assert_eq!(synth_type, NF3REG);
        assert_eq!(synth_size, 0);

        let mut synth_read_args = XdrWriter::with_capacity(48);
        synth_read_args.write_opaque(&synth_fh);
        synth_read_args.write_u64(0);
        synth_read_args.write_u32(64);
        let synth_read_body = client.call_nfs(NFSPROC3_READ, &synth_read_args.buf[4..]);
        let mut srr = XdrReader::new(&synth_read_body);
        assert_eq!(srr.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut srr);
        assert_eq!(srr.read_u32().ok(), Some(0));
        assert_eq!(srr.read_bool().ok(), Some(true));

        server.shutdown();
    }

    #[test]
    fn nfsv3_create_0444_write_unstable_commit_and_read() {
        let (_tmp, _home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // CREATE(GUARDED, mode 0444) simulating git pack/object creation.
        let mut create_args = XdrWriter::with_capacity(128);
        create_args.write_opaque(&root_fh);
        create_args.write_opaque(b"readonly_obj.pack");
        create_args.write_u32(CREATE_GUARDED);
        write_sattr_mode(&mut create_args, Some(0o444));
        let create_body = client.call_nfs(NFSPROC3_CREATE, &create_args.buf[4..]);
        let mut cr = XdrReader::new(&create_body);
        assert_eq!(cr.read_u32().ok(), Some(NFS3_OK));
        assert!(cr.read_bool().expect("fh follows"));
        let file_fh = cr.read_opaque(NFS3_FHSIZE).expect("file fh").to_vec();
        assert!(cr.read_bool().expect("attr follows"));
        let (ftype, mode, _) = decode_fattr_summary(&mut cr);
        assert_eq!(ftype, NF3REG);
        assert_eq!(mode, 0o444);

        // WRITE(UNSTABLE) onto the 0444 file must succeed via RFC 1813 §4.4 accommodation.
        let payload = b"git-pack-object-payload-bytes-0123456789";
        let mut write_args = XdrWriter::with_capacity(128 + payload.len());
        write_args.write_opaque(&file_fh);
        write_args.write_u64(0);
        write_args.write_u32(payload.len() as u32);
        write_args.write_u32(UNSTABLE);
        write_args.write_opaque(payload);
        let write_body = client.call_nfs(NFSPROC3_WRITE, &write_args.buf[4..]);
        let mut wr = XdrReader::new(&write_body);
        assert_eq!(wr.read_u32().ok(), Some(NFS3_OK));
        skip_wcc_data(&mut wr);
        assert_eq!(wr.read_u32().ok(), Some(payload.len() as u32));
        assert_eq!(wr.read_u32().ok(), Some(UNSTABLE));
        let write_verf = wr.read_fixed::<8>().expect("writeverf");

        // COMMIT flushes and returns the exact same 8-byte writeverf.
        let mut commit_args = XdrWriter::with_capacity(48);
        commit_args.write_opaque(&file_fh);
        commit_args.write_u64(0);
        commit_args.write_u32(payload.len() as u32);
        let commit_body = client.call_nfs(NFSPROC3_COMMIT, &commit_args.buf[4..]);
        let mut cmr = XdrReader::new(&commit_body);
        assert_eq!(cmr.read_u32().ok(), Some(NFS3_OK));
        skip_wcc_data(&mut cmr);
        let commit_verf = cmr.read_fixed::<8>().expect("commit writeverf");
        assert_eq!(write_verf, commit_verf);

        // READ verifies bytes AND that mode remained restored to 0444!
        let mut read_args = XdrWriter::with_capacity(48);
        read_args.write_opaque(&file_fh);
        read_args.write_u64(0);
        read_args.write_u32(4096);
        let read_body = client.call_nfs(NFSPROC3_READ, &read_args.buf[4..]);
        let mut rr = XdrReader::new(&read_body);
        assert_eq!(rr.read_u32().ok(), Some(NFS3_OK));
        assert!(rr.read_bool().expect("attr follows"));
        let (_, restored_mode, read_size) = decode_fattr_summary(&mut rr);
        assert_eq!(restored_mode, 0o444);
        assert_eq!(read_size, payload.len() as u64);
        assert_eq!(rr.read_u32().ok(), Some(payload.len() as u32));
        assert_eq!(rr.read_bool().ok(), Some(true)); // eof
        let got = rr.read_opaque(4096).expect("read data");
        assert_eq!(got, payload);

        // CREATE(EXCLUSIVE) with 8-byte createverf: retry with new XID + same verf succeeds,
        // while different verf returns NFS3ERR_EXIST.
        let verf1 = *b"VERF0001";
        let verf2 = *b"VERF0002";
        let mut ex1 = XdrWriter::with_capacity(96);
        ex1.write_opaque(&root_fh);
        ex1.write_opaque(b"exclusive_lock.tmp");
        ex1.write_u32(CREATE_EXCLUSIVE);
        ex1.write_fixed(&verf1);
        let rep_ex1 = client.call_nfs(NFSPROC3_CREATE, &ex1.buf[4..]);
        assert_eq!(XdrReader::new(&rep_ex1).read_u32().ok(), Some(NFS3_OK));

        // Retry with NEW XID and SAME verifier -> NFS3_OK.
        let rep_ex1_retry = client.call_nfs(NFSPROC3_CREATE, &ex1.buf[4..]);
        assert_eq!(
            XdrReader::new(&rep_ex1_retry).read_u32().ok(),
            Some(NFS3_OK)
        );

        // Retry with DIFFERENT verifier -> NFS3ERR_EXIST.
        let mut ex2 = XdrWriter::with_capacity(96);
        ex2.write_opaque(&root_fh);
        ex2.write_opaque(b"exclusive_lock.tmp");
        ex2.write_u32(CREATE_EXCLUSIVE);
        ex2.write_fixed(&verf2);
        let rep_ex2 = client.call_nfs(NFSPROC3_CREATE, &ex2.buf[4..]);
        assert_eq!(XdrReader::new(&rep_ex2).read_u32().ok(), Some(NFS3ERR_EXIST));

        server.shutdown();
    }

    #[test]
    fn nfsv3_symlink_and_readlink_bidirectional_rewriting() {
        let (_tmp, home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // Create symlink pointing to virtual path `/home/dev/hello.txt`.
        let mut sym_args = XdrWriter::with_capacity(160);
        sym_args.write_opaque(&root_fh);
        sym_args.write_opaque(b"link_to_hello");
        write_sattr_mode(&mut sym_args, None);
        sym_args.write_opaque(b"/home/dev/hello.txt");
        let sym_body = client.call_nfs(NFSPROC3_SYMLINK, &sym_args.buf[4..]);
        let mut sr = XdrReader::new(&sym_body);
        assert_eq!(sr.read_u32().ok(), Some(NFS3_OK));
        assert!(sr.read_bool().expect("fh follows"));
        let link_fh = sr.read_opaque(NFS3_FHSIZE).expect("link fh").to_vec();

        // Backing symlink on host disk must have been rewritten to real host home path.
        let backing_target = fs::read_link(home.join("link_to_hello")).expect("host readlink");
        assert_eq!(backing_target, home.join("hello.txt"));

        // READLINK over NFSv3 rewrites back to virtual `/home/dev/hello.txt`.
        let mut rl_args = XdrWriter::with_capacity(40);
        rl_args.write_opaque(&link_fh);
        let rl_body = client.call_nfs(NFSPROC3_READLINK, &rl_args.buf[4..]);
        let mut rlr = XdrReader::new(&rl_body);
        assert_eq!(rlr.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut rlr);
        let virtual_target = rlr.read_opaque(MAX_PATH_BYTES).expect("readlink data");
        assert_eq!(virtual_target, b"/home/dev/hello.txt");

        server.shutdown();
    }

    #[test]
    fn nfsv3_readdirplus_multipage_pagination_and_rename_preserves_fh() {
        let (_tmp, home, mut server, uid, gid) = start_test_server();
        for i in 0..45 {
            fs::write(home.join(format!("item_{i:03}.txt")), format!("data-{i}")).expect("seed");
        }

        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // Paginate READDIRPLUS with small maxcount so multiple pages are required.
        let mut cookie = 0u64;
        let mut cookieverf = [0u8; 8];
        let mut collected = BTreeSet::new();
        let mut pages = 0usize;

        loop {
            let mut args = XdrWriter::with_capacity(64);
            args.write_opaque(&root_fh);
            args.write_u64(cookie);
            args.write_fixed(&cookieverf);
            args.write_u32(1024); // dircount
            args.write_u32(1500); // maxcount -> forces multiple pages
            let body = client.call_nfs(NFSPROC3_READDIRPLUS, &args.buf[4..]);
            let mut rr = XdrReader::new(&body);
            assert_eq!(rr.read_u32().ok(), Some(NFS3_OK));
            skip_post_op_attr(&mut rr);
            cookieverf = rr.read_fixed::<8>().expect("cookieverf");

            let mut page_entries = 0usize;
            while rr.read_bool().expect("value_follows") {
                let _fileid = rr.read_u64().expect("fileid");
                let name = String::from_utf8(rr.read_opaque(255).expect("name").to_vec())
                    .expect("utf8 name");
                let next_cookie = rr.read_u64().expect("cookie");
                assert!(next_cookie > cookie, "cookies must be strictly monotonic");
                cookie = next_cookie;
                skip_post_op_attr(&mut rr);
                if rr.read_bool().expect("fh follows") {
                    let fh = rr.read_opaque(NFS3_FHSIZE).expect("entry fh");
                    assert_eq!(fh.len(), OUR_FHSIZE);
                }
                assert!(collected.insert(name), "duplicate entry across pages");
                page_entries += 1;
            }
            let eof = rr.read_bool().expect("eof");
            pages += 1;
            if eof {
                break;
            }
            assert!(page_entries > 0, "non-eof page must make forward progress");
        }

        assert!(pages >= 3, "expected multi-page READDIRPLUS, got {pages} pages");
        assert!(collected.contains("hello.txt"));
        assert!(collected.contains(".claude"), "redirected cage overlay must appear");
        assert!(collected.contains(METADATA_NEVER_INDEX_NAME));
        assert!(!collected.contains(".berth"), "hidden .berth must not appear");
        for i in 0..45 {
            assert!(collected.contains(&format!("item_{i:03}.txt")));
        }

        // Intra-domain RENAME preserves the existing filehandle!
        let (old_fh, _, _) = client.lookup(&root_fh, "item_000.txt").expect("lookup old");
        let mut ren_args = XdrWriter::with_capacity(128);
        ren_args.write_opaque(&root_fh);
        ren_args.write_opaque(b"item_000.txt");
        ren_args.write_opaque(&root_fh);
        ren_args.write_opaque(b"renamed_000.txt");
        let ren_body = client.call_nfs(NFSPROC3_RENAME, &ren_args.buf[4..]);
        let mut rnr = XdrReader::new(&ren_body);
        assert_eq!(rnr.read_u32().ok(), Some(NFS3_OK));
        skip_wcc_data(&mut rnr);
        skip_wcc_data(&mut rnr);

        // Old handle STILL works for READ after rename!
        let mut read_args = XdrWriter::with_capacity(48);
        read_args.write_opaque(&old_fh);
        read_args.write_u64(0);
        read_args.write_u32(128);
        let read_body = client.call_nfs(NFSPROC3_READ, &read_args.buf[4..]);
        let mut rdr = XdrReader::new(&read_body);
        assert_eq!(rdr.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut rdr);
        let _cnt = rdr.read_u32().expect("count");
        let _eof = rdr.read_bool().expect("eof");
        assert_eq!(rdr.read_opaque(128).expect("data"), b"data-0");

        let (new_fh, _, _) = client.lookup(&root_fh, "renamed_000.txt").expect("lookup new");
        assert_eq!(old_fh, new_fh);

        // Cross-domain RENAME (`HostRoot` -> `CageOverlay`) returns NFS3ERR_XDEV.
        let mut xdev_args = XdrWriter::with_capacity(128);
        xdev_args.write_opaque(&root_fh);
        xdev_args.write_opaque(b"renamed_000.txt");
        xdev_args.write_opaque(&root_fh);
        xdev_args.write_opaque(b".claude.json");
        let xdev_body = client.call_nfs(NFSPROC3_RENAME, &xdev_args.buf[4..]);
        assert_eq!(XdrReader::new(&xdev_body).read_u32().ok(), Some(NFS3ERR_XDEV));

        server.shutdown();
    }

    #[test]
    fn nfsv3_pipelined_concurrent_xids_multifragment_and_drc_retry() {
        let (_tmp, _home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // Pipeline 16 GETATTR calls back-to-back before reading any replies.
        let mut sent_xids = BTreeSet::new();
        let mut getattr_args = XdrWriter::with_capacity(32);
        getattr_args.write_opaque(&root_fh);
        let mut batch = Vec::new();
        for xid in 1000u32..1016u32 {
            sent_xids.insert(xid);
            let frame = RpcTestClient::encode_call_with_xid(
                xid,
                NFS_PROGRAM,
                NFS_VERSION,
                NFSPROC3_GETATTR,
                Some((uid, gid)),
                &getattr_args.buf[4..],
            );
            batch.extend_from_slice(&frame);
        }
        client.stream.write_all(&batch).expect("write pipelined batch");

        let mut received_xids = BTreeSet::new();
        for _ in 0..16 {
            let reply = read_rpc_record(&mut client.stream)
                .expect("read pipelined reply")
                .expect("non-eof");
            let mut r = XdrReader::new(&reply);
            let xid = r.read_u32().expect("xid");
            assert_eq!(r.read_u32().ok(), Some(MSG_REPLY));
            assert_eq!(r.read_u32().ok(), Some(REPLY_MSG_ACCEPTED));
            let _vf = r.read_u32().expect("vf");
            let _vb = r.read_opaque(400).expect("vb");
            assert_eq!(r.read_u32().ok(), Some(ACCEPT_SUCCESS));
            assert_eq!(r.read_u32().ok(), Some(NFS3_OK));
            assert!(received_xids.insert(xid));
        }
        assert_eq!(sent_xids, received_xids);

        // Multi-fragment TCP ONC-RPC record: split a single GETATTR call into 3 fragments!
        let single_frame = RpcTestClient::encode_call_with_xid(
            2001,
            NFS_PROGRAM,
            NFS_VERSION,
            NFSPROC3_GETATTR,
            Some((uid, gid)),
            &getattr_args.buf[4..],
        );
        let payload = &single_frame[4..];
        let split1 = payload.len() / 3;
        let split2 = (payload.len() * 2) / 3;
        let mut multi_frag = Vec::new();
        for (idx, chunk) in [
            &payload[..split1],
            &payload[split1..split2],
            &payload[split2..],
        ]
        .iter()
        .enumerate()
        {
            let is_last = idx == 2;
            let hdr = if is_last {
                0x8000_0000u32 | (chunk.len() as u32)
            } else {
                chunk.len() as u32
            };
            multi_frag.extend_from_slice(&hdr.to_be_bytes());
            multi_frag.extend_from_slice(chunk);
        }
        client.stream.write_all(&multi_frag).expect("write multi-fragment RPC");
        let mf_reply = read_rpc_record(&mut client.stream)
            .expect("read multi-fragment reply")
            .expect("non-eof");
        let mut mfr = XdrReader::new(&mf_reply);
        assert_eq!(mfr.read_u32().ok(), Some(2001));
        assert_eq!(mfr.read_u32().ok(), Some(MSG_REPLY));
        assert_eq!(mfr.read_u32().ok(), Some(REPLY_MSG_ACCEPTED));
        let _ = mfr.read_u32();
        let _ = mfr.read_opaque(400);
        assert_eq!(mfr.read_u32().ok(), Some(ACCEPT_SUCCESS));
        assert_eq!(mfr.read_u32().ok(), Some(NFS3_OK));

        // Verify DRC replay: send CREATE(GUARDED) twice with the EXACT SAME XID.
        let mut create_args = XdrWriter::with_capacity(96);
        create_args.write_opaque(&root_fh);
        create_args.write_opaque(b"drc_guarded.txt");
        create_args.write_u32(CREATE_GUARDED);
        write_sattr_mode(&mut create_args, Some(0o644));

        let dup_xid = 9999u32;
        let frame = RpcTestClient::encode_call_with_xid(
            dup_xid,
            NFS_PROGRAM,
            NFS_VERSION,
            NFSPROC3_CREATE,
            Some((uid, gid)),
            &create_args.buf[4..],
        );

        client.stream.write_all(&frame).expect("first create");
        let rep1 = read_rpc_record(&mut client.stream)
            .expect("read rep1")
            .expect("non-eof");
        client.stream.write_all(&frame).expect("retransmitted create");
        let rep2 = read_rpc_record(&mut client.stream)
            .expect("read rep2")
            .expect("non-eof");
        assert_eq!(rep1, rep2, "DRC retry must return identical NFS3_OK reply");

        let stats = server.stats();
        assert!(stats.total_rpcs >= 20);
        server.shutdown();
    }

    #[test]
    fn nfsv3_setattr_mkdir_rmdir_link_remove_and_mknod() {
        let (_tmp, _home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        let (hello_fh, _, _) = client.lookup(&root_fh, "hello.txt").expect("lookup hello");

        // SETATTR guard mismatch returns NFS3ERR_NOT_SYNC.
        let mut bad_guard = XdrWriter::with_capacity(96);
        bad_guard.write_opaque(&hello_fh);
        write_sattr_mode(&mut bad_guard, Some(0o600));
        bad_guard.write_bool(true); // guard check = true
        bad_guard.write_u32(1); // bogus ctime seconds
        bad_guard.write_u32(2); // bogus ctime nseconds
        let bg_body = client.call_nfs(NFSPROC3_SETATTR, &bad_guard.buf[4..]);
        assert_eq!(
            XdrReader::new(&bg_body).read_u32().ok(),
            Some(NFS3ERR_NOT_SYNC)
        );

        // SETATTR truncate size + explicit client mtime.
        let mut sattr = XdrWriter::with_capacity(96);
        sattr.write_opaque(&hello_fh);
        sattr.write_bool(true);
        sattr.write_u32(0o640); // mode
        sattr.write_bool(false); // uid
        sattr.write_bool(false); // gid
        sattr.write_bool(true);
        sattr.write_u64(5); // truncate "hello nfsv3\n" -> "hello"
        sattr.write_u32(SET_TO_SERVER_TIME); // atime
        sattr.write_u32(SET_TO_CLIENT_TIME); // mtime
        sattr.write_u32(1_700_000_000);
        sattr.write_u32(123_456_000);
        sattr.write_bool(false); // no guard
        let sa_body = client.call_nfs(NFSPROC3_SETATTR, &sattr.buf[4..]);
        assert_eq!(XdrReader::new(&sa_body).read_u32().ok(), Some(NFS3_OK));

        // LINK hardlink + REMOVE.
        let mut link_args = XdrWriter::with_capacity(96);
        link_args.write_opaque(&hello_fh);
        link_args.write_opaque(&root_fh);
        link_args.write_opaque(b"hello_link.txt");
        let link_body = client.call_nfs(NFSPROC3_LINK, &link_args.buf[4..]);
        assert_eq!(XdrReader::new(&link_body).read_u32().ok(), Some(NFS3_OK));

        let mut rm_args = XdrWriter::with_capacity(96);
        rm_args.write_opaque(&root_fh);
        rm_args.write_opaque(b"hello_link.txt");
        let rm_body = client.call_nfs(NFSPROC3_REMOVE, &rm_args.buf[4..]);
        assert_eq!(XdrReader::new(&rm_body).read_u32().ok(), Some(NFS3_OK));

        // MKDIR + RMDIR.
        let mut mk_args = XdrWriter::with_capacity(96);
        mk_args.write_opaque(&root_fh);
        mk_args.write_opaque(b"subdir");
        write_sattr_mode(&mut mk_args, Some(0o750));
        let mk_body = client.call_nfs(NFSPROC3_MKDIR, &mk_args.buf[4..]);
        assert_eq!(XdrReader::new(&mk_body).read_u32().ok(), Some(NFS3_OK));

        let mut rmd_args = XdrWriter::with_capacity(96);
        rmd_args.write_opaque(&root_fh);
        rmd_args.write_opaque(b"subdir");
        let rmd_body = client.call_nfs(NFSPROC3_RMDIR, &rmd_args.buf[4..]);
        assert_eq!(XdrReader::new(&rmd_body).read_u32().ok(), Some(NFS3_OK));

        // MKNOD: FIFO succeeds, CHR returns NFS3ERR_NOTSUPP.
        let mut fifo_args = XdrWriter::with_capacity(96);
        fifo_args.write_opaque(&root_fh);
        fifo_args.write_opaque(b"test.fifo");
        fifo_args.write_u32(NF3FIFO);
        write_sattr_mode(&mut fifo_args, Some(0o644));
        let fifo_body = client.call_nfs(NFSPROC3_MKNOD, &fifo_args.buf[4..]);
        assert_eq!(XdrReader::new(&fifo_body).read_u32().ok(), Some(NFS3_OK));

        let mut chr_args = XdrWriter::with_capacity(112);
        chr_args.write_opaque(&root_fh);
        chr_args.write_opaque(b"bad.chr");
        chr_args.write_u32(NF3CHR);
        write_sattr_mode(&mut chr_args, Some(0o600));
        chr_args.write_u32(1);
        chr_args.write_u32(3);
        let chr_body = client.call_nfs(NFSPROC3_MKNOD, &chr_args.buf[4..]);
        assert_eq!(
            XdrReader::new(&chr_body).read_u32().ok(),
            Some(NFS3ERR_NOTSUPP)
        );

        server.shutdown();
    }

    #[test]
    fn nfsv3_readdir_access_stale_handles_sync_write_and_mountpoint_safety() {
        let (tmp, home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // Test-mode opt-in allows a second MNT when explicitly enabled.
        server.set_allow_multiple_mounts(true);
        let root_fh_2 = client.mount(&export).expect("test-mode second mount");
        assert_eq!(root_fh, root_fh_2);

        // Stale epoch -> NFS3ERR_STALE; truncated handle -> NFS3ERR_BADHANDLE.
        let mut stale_fh = root_fh.clone();
        stale_fh[0] ^= 0xFF;
        let mut st_args = XdrWriter::with_capacity(32);
        st_args.write_opaque(&stale_fh);
        let st_body = client.call_nfs(NFSPROC3_GETATTR, &st_args.buf[4..]);
        assert_eq!(XdrReader::new(&st_body).read_u32().ok(), Some(NFS3ERR_STALE));

        let mut bad_args = XdrWriter::with_capacity(32);
        bad_args.write_opaque(&[1, 2, 3, 4]);
        let bad_body = client.call_nfs(NFSPROC3_GETATTR, &bad_args.buf[4..]);
        assert_eq!(
            XdrReader::new(&bad_body).read_u32().ok(),
            Some(NFS3ERR_BADHANDLE)
        );

        // ACCESS on root dir grants READ | LOOKUP | MODIFY | EXTEND | DELETE.
        let all_bits = ACCESS3_READ
            | ACCESS3_LOOKUP
            | ACCESS3_MODIFY
            | ACCESS3_EXTEND
            | ACCESS3_DELETE
            | ACCESS3_EXECUTE;
        let mut acc_args = XdrWriter::with_capacity(40);
        acc_args.write_opaque(&root_fh);
        acc_args.write_u32(all_bits);
        let acc_body = client.call_nfs(NFSPROC3_ACCESS, &acc_args.buf[4..]);
        let mut ar = XdrReader::new(&acc_body);
        assert_eq!(ar.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut ar);
        let granted = ar.read_u32().expect("access bits");
        assert_eq!(
            granted,
            ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE
        );

        // WRITE(DATA_SYNC) returns committed = FILE_SYNC.
        let (hello_fh, _, _) = client.lookup(&root_fh, "hello.txt").expect("lookup hello");
        let mut sync_w = XdrWriter::with_capacity(64);
        sync_w.write_opaque(&hello_fh);
        sync_w.write_u64(0);
        sync_w.write_u32(4);
        sync_w.write_u32(DATA_SYNC);
        sync_w.write_opaque(b"SYNC");
        let sync_body = client.call_nfs(NFSPROC3_WRITE, &sync_w.buf[4..]);
        let mut swr = XdrReader::new(&sync_body);
        assert_eq!(swr.read_u32().ok(), Some(NFS3_OK));
        skip_wcc_data(&mut swr);
        assert_eq!(swr.read_u32().ok(), Some(4));
        assert_eq!(swr.read_u32().ok(), Some(FILE_SYNC));

        // READDIR (proc 16) with bad zero cookieverf on cookie>0 returns NFS3ERR_BAD_COOKIE,
        // and tiny count returns NFS3ERR_TOOSMALL.
        let mut bad_cookie = XdrWriter::with_capacity(64);
        bad_cookie.write_opaque(&root_fh);
        bad_cookie.write_u64(1);
        bad_cookie.write_fixed(&[0u8; 8]);
        bad_cookie.write_u32(4096);
        let bc_body = client.call_nfs(NFSPROC3_READDIR, &bad_cookie.buf[4..]);
        assert_eq!(
            XdrReader::new(&bc_body).read_u32().ok(),
            Some(NFS3ERR_BAD_COOKIE)
        );

        let mut tiny_rd = XdrWriter::with_capacity(64);
        tiny_rd.write_opaque(&root_fh);
        tiny_rd.write_u64(0);
        tiny_rd.write_fixed(&[0u8; 8]);
        tiny_rd.write_u32(32);
        let trd_body = client.call_nfs(NFSPROC3_READDIR, &tiny_rd.buf[4..]);
        assert_eq!(
            XdrReader::new(&trd_body).read_u32().ok(),
            Some(NFS3ERR_TOOSMALL)
        );

        // Normal READDIR succeeds and hides `.berth`.
        let mut ok_rd = XdrWriter::with_capacity(64);
        ok_rd.write_opaque(&root_fh);
        ok_rd.write_u64(0);
        ok_rd.write_fixed(&[0u8; 8]);
        ok_rd.write_u32(8192);
        let rd_body = client.call_nfs(NFSPROC3_READDIR, &ok_rd.buf[4..]);
        let mut rdr = XdrReader::new(&rd_body);
        assert_eq!(rdr.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut rdr);
        let _verf = rdr.read_fixed::<8>().expect("verf");
        let mut names = BTreeSet::new();
        while rdr.read_bool().expect("follows") {
            let _fid = rdr.read_u64().expect("fid");
            let name = String::from_utf8(rdr.read_opaque(255).expect("name").to_vec())
                .expect("utf8");
            let _cookie = rdr.read_u64().expect("cookie");
            names.insert(name);
        }
        assert!(rdr.read_bool().expect("eof"));
        assert!(names.contains("hello.txt"));
        assert!(!names.contains(".berth"));

        // Safe mountpoint validation: rejects relative / `..` / symlinks / regular files,
        // and tightens permissive directory modes to 0700.
        assert!(validate_mountpoint_path(Path::new("relative/path")).is_err());
        assert!(validate_mountpoint_path(Path::new("/tmp/../escape")).is_err());
        let sym_mp = tmp.path().join("sym_mp");
        rustix::fs::symlink(&home, &sym_mp).expect("create symlink mp");
        assert!(ensure_safe_mountpoint_dir(&sym_mp, uid).is_err());

        let file_mp = tmp.path().join("file_mp");
        fs::write(&file_mp, b"not a dir").expect("create file mp");
        assert!(ensure_safe_mountpoint_dir(&file_mp, uid).is_err());

        let loose_mp = tmp.path().join("loose_mp");
        fs::create_dir(&loose_mp).expect("create loose dir");
        rustix::fs::chmod(&loose_mp, Mode::from_raw_mode(0o755 as _)).expect("chmod 755");
        ensure_safe_mountpoint_dir(&loose_mp, uid).expect("tighten safe dir");
        let tightened = fs::symlink_metadata(&loose_mp).expect("stat loose_mp").mode() & 0o7777;
        assert_eq!(tightened, 0o700);

        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(
                MacOsNfsMount::force_unmount_stale(&loose_mp)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Unsupported
            );
        }

        server.shutdown();
    }

    #[test]
    fn nfsv3_drc_peer_isolation_and_fragment_cap() {
        let (_tmp, home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut c1 = RpcTestClient::connect(server.port(), uid, gid);
        let mut c2 = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = c1.mount(&export).expect("mount");

        // Two distinct connections reusing the exact same XID on CREATE must NOT
        // collide in the DRC (keyed by `(peer_port, xid, proc)`).
        let shared_xid = 7777u32;

        let mut args1 = XdrWriter::with_capacity(96);
        args1.write_opaque(&root_fh);
        args1.write_opaque(b"peer_a.txt");
        args1.write_u32(CREATE_GUARDED);
        write_sattr_mode(&mut args1, Some(0o644));
        let frame1 = RpcTestClient::encode_call_with_xid(
            shared_xid,
            NFS_PROGRAM,
            NFS_VERSION,
            NFSPROC3_CREATE,
            Some((uid, gid)),
            &args1.buf[4..],
        );

        let mut args2 = XdrWriter::with_capacity(96);
        args2.write_opaque(&root_fh);
        args2.write_opaque(b"peer_b.txt");
        args2.write_u32(CREATE_GUARDED);
        write_sattr_mode(&mut args2, Some(0o644));
        let frame2 = RpcTestClient::encode_call_with_xid(
            shared_xid,
            NFS_PROGRAM,
            NFS_VERSION,
            NFSPROC3_CREATE,
            Some((uid, gid)),
            &args2.buf[4..],
        );

        c1.stream.write_all(&frame1).expect("send c1 create");
        let rep1 = read_rpc_record(&mut c1.stream)
            .expect("read rep1")
            .expect("non-eof rep1");
        c2.stream.write_all(&frame2).expect("send c2 create");
        let rep2 = read_rpc_record(&mut c2.stream)
            .expect("read rep2")
            .expect("non-eof rep2");

        // Both must succeed and produce distinct filehandles + files on disk.
        let parse_fh = |rep: &[u8]| -> Vec<u8> {
            let mut r = XdrReader::new(rep);
            assert_eq!(r.read_u32().ok(), Some(shared_xid));
            assert_eq!(r.read_u32().ok(), Some(MSG_REPLY));
            assert_eq!(r.read_u32().ok(), Some(REPLY_MSG_ACCEPTED));
            let _ = r.read_u32();
            let _ = r.read_opaque(400);
            assert_eq!(r.read_u32().ok(), Some(ACCEPT_SUCCESS));
            assert_eq!(r.read_u32().ok(), Some(NFS3_OK));
            assert_eq!(r.read_bool().ok(), Some(true));
            r.read_opaque(NFS3_FHSIZE).expect("fh").to_vec()
        };
        let fh1 = parse_fh(&rep1);
        let fh2 = parse_fh(&rep2);
        assert_ne!(fh1, fh2, "distinct peers reusing XID must not share DRC reply");
        assert!(home.join("peer_a.txt").exists());
        assert!(home.join("peer_b.txt").exists());

        // Fragment-bomb guard: >64 zero-length non-last fragments must be rejected.
        let mut bomb = TcpStream::connect(("127.0.0.1", server.port())).expect("connect bomb");
        bomb.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");
        let mut bomb_bytes = Vec::with_capacity((MAX_RPC_FRAGMENTS_PER_MSG + 2) * 4);
        for _ in 0..=MAX_RPC_FRAGMENTS_PER_MSG {
            bomb_bytes.extend_from_slice(&0u32.to_be_bytes());
        }
        let _ = bomb.write_all(&bomb_bytes);
        let mut probe = [0u8; 1];
        let closed = match bomb.read(&mut probe) {
            Ok(0) => true,
            Err(_) => true,
            Ok(_) => false,
        };
        assert!(closed, "server must close connection exceeding fragment cap");

        server.shutdown();
    }

    #[test]
    fn nfsv3_write_stale_inode_replacement_and_pinned_fchmod_restore() {
        let (_tmp, home, mut server, uid, gid) = start_test_server();
        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // Create a 0444 file simulating a git object/pack.
        let mut create_args = XdrWriter::with_capacity(96);
        create_args.write_opaque(&root_fh);
        create_args.write_opaque(b"pinned_ro.pack");
        create_args.write_u32(CREATE_GUARDED);
        write_sattr_mode(&mut create_args, Some(0o444));
        let create_body = client.call_nfs(NFSPROC3_CREATE, &create_args.buf[4..]);
        let mut cr = XdrReader::new(&create_body);
        assert_eq!(cr.read_u32().ok(), Some(NFS3_OK));
        assert!(cr.read_bool().expect("fh follows"));
        let file_fh = cr.read_opaque(NFS3_FHSIZE).expect("file fh").to_vec();
        let parsed_fh = FileHandle::from_bytes(&file_fh).expect("decode fh");
        let node = server
            .state
            .vfs
            .get_node(parsed_fh.node_id)
            .expect("node registered");

        // Exercise pinned-FD owner-write guard directly (even when tests run as root):
        // unlink & replace the path mid-write with a 0644 file; `ModeRestoreGuard`
        // must restore the original pinned inode via `fchmod`, NEVER clobbering the
        // replacement file's 0644 mode!
        let path = home.join("pinned_ro.pack");
        with_owner_write_pinned_fd(&server.state, &node, |fresh| {
            write_all_at(fresh, b"orig-bytes", 0)?;
            fs::remove_file(&path)?;
            fs::write(&path, b"replacement-content")?;
            rustix::fs::chmod(&path, Mode::from_raw_mode(0o644 as _))
                .map_err(io::Error::from)?;
            Ok(())
        })
        .expect("pinned owner write succeeds");

        let repl_mode = fs::symlink_metadata(&path).expect("stat replacement").mode() & 0o7777;
        assert_eq!(
            repl_mode, 0o644,
            "pinned-FD fchmod restore must never mutate replacement file mode"
        );

        // Now WRITE through the stale `file_fh` must detect the `(dev, ino)`
        // mismatch and return NFS3ERR_STALE without touching the replacement file!
        let mut write_args = XdrWriter::with_capacity(96);
        write_args.write_opaque(&file_fh);
        write_args.write_u64(0);
        write_args.write_u32(4);
        write_args.write_u32(FILE_SYNC);
        write_args.write_opaque(b"EVIL");
        let write_body = client.call_nfs(NFSPROC3_WRITE, &write_args.buf[4..]);
        assert_eq!(
            XdrReader::new(&write_body).read_u32().ok(),
            Some(NFS3ERR_STALE)
        );
        assert_eq!(
            fs::read(&path).expect("read replacement"),
            b"replacement-content"
        );

        server.shutdown();
    }

    #[test]
    fn nfsv3_readdir_evicted_mtime_bad_cookie_and_mount_verification() {
        let (_tmp, home, mut server, uid, gid) = start_test_server();
        for i in 0..10 {
            fs::write(home.join(format!("f_{i:02}.txt")), b"x").expect("seed");
        }

        let export = server.export_path().to_string();
        let mut client = RpcTestClient::connect(server.port(), uid, gid);
        let root_fh = client.mount(&export).expect("mount");

        // Request page 1 of READDIR with small count to obtain a continuation cookie.
        let mut args = XdrWriter::with_capacity(64);
        args.write_opaque(&root_fh);
        args.write_u64(0);
        args.write_fixed(&[0u8; 8]);
        args.write_u32(256);
        let body = client.call_nfs(NFSPROC3_READDIR, &args.buf[4..]);
        let mut rr = XdrReader::new(&body);
        assert_eq!(rr.read_u32().ok(), Some(NFS3_OK));
        skip_post_op_attr(&mut rr);
        let verf = rr.read_fixed::<8>().expect("cookieverf");
        let mut next_cookie = 0u64;
        while rr.read_bool().expect("follows") {
            let _fid = rr.read_u64().expect("fid");
            let _name = rr.read_opaque(255).expect("name");
            next_cookie = rr.read_u64().expect("cookie");
        }
        assert!(!rr.read_bool().expect("eof"), "expected more pages");
        assert!(next_cookie > 0);

        // Simulate LRU eviction AND directory mtime mutation.
        server
            .state
            .dir_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        fs::write(home.join("new_entry.txt"), b"changed").expect("mutate dir");
        let bumped = Timestamps {
            last_access: Timespec {
                tv_sec: 1_900_000_000,
                tv_nsec: 123_456_789,
            },
            last_modification: Timespec {
                tv_sec: 1_900_000_000,
                tv_nsec: 123_456_789,
            },
        };
        rustix::fs::utimensat(CWD, &home, &bumped, AtFlags::empty()).expect("bump dir mtime");

        // Continuation with evicted snapshot + changed mtime -> NFS3ERR_BAD_COOKIE.
        let mut cont = XdrWriter::with_capacity(64);
        cont.write_opaque(&root_fh);
        cont.write_u64(next_cookie);
        cont.write_fixed(&verf);
        cont.write_u32(4096);
        let cont_body = client.call_nfs(NFSPROC3_READDIR, &cont.buf[4..]);
        assert_eq!(
            XdrReader::new(&cont_body).read_u32().ok(),
            Some(NFS3ERR_BAD_COOKIE)
        );

        // Mount table parser & NFSv3 NULL probe verification:
        // - Live NFSv3 server responds to NULL probe; non-NFS TCP listener does NOT.
        assert!(probe_nfsv3_null(server.port()));
        let non_nfs = TcpListener::bind(("127.0.0.1", 0)).expect("bind dummy tcp");
        let non_nfs_port = non_nfs.local_addr().expect("dummy addr").port();
        let dummy_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = non_nfs.accept() {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            }
        });
        assert!(
            !probe_nfsv3_null(non_nfs_port),
            "stale detection must not blindly trust a non-NFS TCP listener"
        );
        let _ = dummy_handle.join();

        let mount_out =
            "127.0.0.1:/00deadbeef112233445566778899aabb on /Users/Shared/dev (nfs, nobrowse)\n";
        let nfsstat_out = "\
/Users/Shared/dev from 127.0.0.1:/00deadbeef112233445566778899aabb
  -- Current mount parameters:
     NFS parameters: vers=3,tcp,port=54321,mountport=54321,rsize=1048576
     File system locations:
       /00deadbeef112233445566778899aabb @ 127.0.0.1 (127.0.0.1)
     Status flags: 0x0
";
        let info = parse_mount_and_nfsstat("/Users/Shared/dev", mount_out, Some(nfsstat_out))
            .expect("parsed mount info");
        assert!(!info.marked_dead, "hex UUID containing 'dead' must not trigger dead flag");
        assert_eq!(info.port, Some(54321));
        assert!(mounted_info_matches_server(
            &info,
            54321,
            "/00deadbeef112233445566778899aabb"
        ));
        assert!(!mounted_info_matches_server(
            &info,
            59999,
            "/00deadbeef112233445566778899aabb"
        ));

        server.shutdown();
    }
}
