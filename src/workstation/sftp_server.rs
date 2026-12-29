//! Extended SFTP v3 server (`ExtendedSftpServer`) and cache-coherence hub
//! (`SftpCoherenceHub`) for the hidden `workstation` (`10.200.0.10:22`) bridge.
//!
//! Speaks standard SFTP v3 plus the exact vendor extensions matching
//! `companions/berth-sshfs`:
//! - `posix-rename@openssh.com`
//! - `hardlink@openssh.com`
//! - `fsync@openssh.com`
//! - `statvfs@openssh.com`
//! - `readdirplus@openssh.ext`
//! - `notify-inval@openssh.ext` (server-push monotonic invalidations)
//! - `barrier-ack@openssh.ext` (client ACK of invalidation `seq: u64`)
//!
//! Supports 1 MiB chunk reads/writes, tracks in-flight guest writes via
//! [`InFlightWriteTracker`], integrates `notify` with explicit
//! `"subtree_overflow"` emission, and exposes [`SftpCoherenceHub::pre_ssh_drain`],
//! [`SftpCoherenceHub::post_ssh_invalidate`], and [`SftpCoherenceHub::revoke_grant`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as _};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::workstation::fs_backend::{
    FsDirEntry, FsError, FsErrorKind, FsHandleId, FsMeta, FsOpenFlags, FsSetAttr, FsStatVfs,
    MountPolicyGuard,
};

// ---------------------------------------------------------------------------
// SFTP v3 wire constants & extension names
// ---------------------------------------------------------------------------

pub const SFTP_PROTOCOL_VERSION: u32 = 3;

/// Maximum incoming/outgoing SFTP frame payload size (4 MiB).
pub const MAX_SFTP_PACKET_BYTES: usize = 4 * 1024 * 1024;

/// Maximum single read/write I/O chunk size supported (1 MiB).
pub const MAX_SFTP_IO_CHUNK_BYTES: usize = 1024 * 1024;

/// Maximum encoded SFTP packet body size for a single `readdirplus@openssh.ext`
/// reply (2 MiB, safely below the 4 MiB [`MAX_SFTP_PACKET_BYTES`] client limit).
/// Larger directories return `SSH_FX_OP_UNSUPPORTED` so clients cleanly fall back
/// to paginated `OPENDIR`/`READDIR`/`CLOSE`.
pub const MAX_READDIRPLUS_REPLY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum entries returned in a single standard `SSH_FXP_READDIR` reply.
const MAX_READDIR_BATCH: usize = 256;

/// Maximum concurrent in-flight SFTP filesystem requests per session.
/// Kept strictly above the guest `berth-sshfs` client's default in-flight cap (64)
/// so pipelined client workloads can never stall the reader loop ahead of a
/// fast-path `barrier-ack@openssh.ext` frame while still bounding host resources.
const MAX_CONCURRENT_SFTP_REQUESTS: usize = 128;

/// Bounded per-session queue capacity for server-pushed invalidations.
const INVAL_CHANNEL_CAPACITY: usize = 512;

pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_FSETSTAT: u8 = 10;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_SYMLINK: u8 = 20;

pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;

pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

pub const SSH_FX_OK: u32 = 0;
pub const SSH_FX_EOF: u32 = 1;
pub const SSH_FX_NO_SUCH_FILE: u32 = 2;
pub const SSH_FX_PERMISSION_DENIED: u32 = 3;
pub const SSH_FX_FAILURE: u32 = 4;
pub const SSH_FX_BAD_MESSAGE: u32 = 5;
pub const SSH_FX_OP_UNSUPPORTED: u32 = 8;

pub const SSH_FXF_READ: u32 = 0x0000_0001;
pub const SSH_FXF_WRITE: u32 = 0x0000_0002;
pub const SSH_FXF_APPEND: u32 = 0x0000_0004;
pub const SSH_FXF_CREAT: u32 = 0x0000_0008;
pub const SSH_FXF_TRUNC: u32 = 0x0000_0010;
pub const SSH_FXF_EXCL: u32 = 0x0000_0020;

pub const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
pub const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
pub const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
pub const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

pub const EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";
pub const EXT_HARDLINK: &str = "hardlink@openssh.com";
pub const EXT_FSYNC: &str = "fsync@openssh.com";
pub const EXT_STATVFS: &str = "statvfs@openssh.com";
pub const EXT_READDIRPLUS: &str = "readdirplus@openssh.ext";
pub const EXT_NOTIFY_INVAL: &str = "notify-inval@openssh.ext";
pub const EXT_BARRIER_ACK: &str = "barrier-ack@openssh.ext";

/// Errors returned by SFTP transport and cache-coherence barriers.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SftpServerError {
    #[error("in-flight write drain timed out after {0:?}")]
    DrainTimeout(Duration),
    #[error("post-SSH invalidation barrier-ack timed out after {0:?} (seq {1})")]
    BarrierAckTimeout(Duration, u64),
    #[error("SFTP protocol error: {0}")]
    Protocol(String),
    #[error("SFTP I/O error: {0}")]
    Io(String),
    #[error("filesystem watcher error: {0}")]
    Watcher(String),
}

impl From<io::Error> for SftpServerError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Invalidation payload (`notify-inval@openssh.ext`)
// ---------------------------------------------------------------------------

/// Cache invalidation kind pushed via `notify-inval@openssh.ext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalKind {
    Inode,
    Entry,
    SubtreeOverflow,
}

/// Server-push invalidation payload encoded as JSON inside `notify-inval@openssh.ext`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyInvalPayload {
    pub seq: u64,
    pub kind: InvalKind,
    pub path: String,
    pub parent: String,
    pub name: String,
}

/// Decoded wire entry returned by `readdirplus@openssh.ext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDirEntry {
    pub name: String,
    pub attrs: WireFileAttrs,
}

/// Decoded SFTP v3 `ATTRS` structure including Berth extended inode fields.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WireFileAttrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
    pub extended: BTreeMap<String, String>,
}

impl WireFileAttrs {
    pub fn from_fs_meta(meta: &FsMeta) -> Self {
        let mut extended = BTreeMap::new();
        extended.insert("dev".to_string(), meta.dev.to_string());
        extended.insert("ino".to_string(), meta.ino.to_string());
        extended.insert("nlink".to_string(), meta.nlink.to_string());
        extended.insert("mtime_ns".to_string(), meta.mtime_nsecs.to_string());
        Self {
            size: Some(meta.size),
            uid: Some(meta.uid),
            gid: Some(meta.gid),
            permissions: Some(meta.mode),
            atime: Some(meta.atime_secs.max(0) as u32),
            mtime: Some(meta.mtime_secs.max(0) as u32),
            extended,
        }
    }

    pub fn to_set_attr(&self) -> FsSetAttr {
        FsSetAttr {
            size: self.size,
            uid: self.uid,
            gid: self.gid,
            mode: self.permissions,
            atime_secs: self.atime.map(i64::from),
            mtime_secs: self.mtime.map(i64::from),
        }
    }

    pub fn ino(&self) -> Option<u64> {
        self.extended.get("ino").and_then(|v| v.parse::<u64>().ok())
    }

    pub fn dev(&self) -> Option<u64> {
        self.extended.get("dev").and_then(|v| v.parse::<u64>().ok())
    }

    pub fn nlink(&self) -> Option<u64> {
        self.extended
            .get("nlink")
            .and_then(|v| v.parse::<u64>().ok())
    }
}

// ---------------------------------------------------------------------------
// InFlightWriteTracker
// ---------------------------------------------------------------------------

/// Tracks active mutating guest SFTP operations so [`SftpCoherenceHub::pre_ssh_drain`]
/// can wait until all in-flight guest FUSE writes commit before running a host command.
#[derive(Debug, Default)]
pub struct InFlightWriteTracker {
    in_flight: AtomicUsize,
    drained: Notify,
}

impl InFlightWriteTracker {
    pub fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            drained: Notify::new(),
        }
    }

    /// Marks one mutating operation as in-flight until the returned guard is dropped.
    pub fn begin_write(self: &Arc<Self>) -> InFlightWriteGuard {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightWriteGuard {
            tracker: Arc::clone(self),
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Awaits completion of all in-flight guest writes up to `timeout`.
    pub async fn drain(&self, timeout: Duration) -> Result<(), SftpServerError> {
        let wait_fut = async {
            loop {
                // Register waiter BEFORE checking count to avoid missed notifications.
                let notified = self.drained.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.in_flight.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait_fut)
            .await
            .map_err(|_| SftpServerError::DrainTimeout(timeout))
    }
}

/// RAII guard decrementing [`InFlightWriteTracker`] upon completion.
#[derive(Debug)]
pub struct InFlightWriteGuard {
    tracker: Arc<InFlightWriteTracker>,
}

impl Drop for InFlightWriteGuard {
    fn drop(&mut self) {
        let prev = self.tracker.in_flight.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.tracker.drained.notify_waiters();
        }
    }
}

// ---------------------------------------------------------------------------
// SftpCoherenceHub (shared across SFTP sessions, notify watcher, & SSH exec)
// ---------------------------------------------------------------------------

struct SessionInvalState {
    /// Strictly ascending `seq` FIFO queue of pending outbound invalidations.
    queue: VecDeque<NotifyInvalPayload>,
    /// Coalesced root `SubtreeOverflow` when `queue` hits capacity for non-barrier
    /// watcher events. Drained strictly AFTER `queue` is empty (or flushed into
    /// `queue` ahead of any barrier) so `seq` order on the wire is strictly monotonic.
    tail_overflow: Option<NotifyInvalPayload>,
    /// Highest `seq` dequeued by the session writer for wire transmission.
    dispatched_seq: u64,
    /// Highest valid `seq` acknowledged by the client (never exceeds `dispatched_seq`).
    acked_seq: u64,
    /// Exact barrier target `seq` completion tracking for this session.
    /// `target_seq -> completed`: marked `true` ONLY when an explicit
    /// `barrier-ack@openssh.ext` for `target_seq` arrives after `target_seq` has
    /// been dispatched on the wire (never satisfied by an unrelated watcher event `N+1`).
    pending_barriers: HashMap<u64, bool>,
    /// True once the session stream/writer has closed.
    closed: bool,
}

struct RegisteredSession {
    state: Mutex<SessionInvalState>,
    outbox_notify: Arc<Notify>,
    ack_notify: Arc<Notify>,
}

impl RegisteredSession {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SessionInvalState {
                queue: VecDeque::new(),
                tail_overflow: None,
                dispatched_seq: 0,
                acked_seq: 0,
                pending_barriers: HashMap::new(),
                closed: false,
            }),
            outbox_notify: Arc::new(Notify::new()),
            ack_notify: Arc::new(Notify::new()),
        })
    }

    fn enqueue_nonblocking(&self, payload: NotifyInvalPayload) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return false;
        }
        if st.tail_overflow.is_some() || st.queue.len() >= INVAL_CHANNEL_CAPACITY {
            // Coalesce at the tail while preserving strict monotonic `seq` ordering.
            st.tail_overflow = Some(NotifyInvalPayload {
                seq: payload.seq,
                kind: InvalKind::SubtreeOverflow,
                path: "/".to_string(),
                parent: String::new(),
                name: String::new(),
            });
        } else {
            st.queue.push_back(payload);
        }
        true
    }

    fn enqueue_barrier(&self, events: &[NotifyInvalPayload], target_seq: u64) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return false;
        }
        // Flush any earlier coalesced overflow ahead of this barrier so `seq` stays
        // strictly increasing on the wire.
        if let Some(ov) = st.tail_overflow.take() {
            st.queue.push_back(ov);
        }
        for ev in events {
            st.queue.push_back(ev.clone());
        }
        st.pending_barriers.insert(target_seq, false);
        true
    }

    fn pop_next_inval(&self) -> Option<NotifyInvalPayload> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return None;
        }
        let ev = st.queue.pop_front().or_else(|| st.tail_overflow.take())?;
        debug_assert!(
            ev.seq > st.dispatched_seq,
            "outbound notify-inval seq must be strictly monotonic ({} <= {})",
            ev.seq,
            st.dispatched_seq
        );
        st.dispatched_seq = st.dispatched_seq.max(ev.seq);
        Some(ev)
    }

    /// Records a client `barrier-ack@openssh.ext` for `ack_seq`.
    /// Returns `false` if `ack_seq` is zero or has not yet been dispatched on this session.
    fn record_barrier_ack(&self, ack_seq: u64) -> bool {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if ack_seq == 0 || ack_seq > st.dispatched_seq {
                return false;
            }
            st.acked_seq = st.acked_seq.max(ack_seq);
            if let Some(done) = st.pending_barriers.get_mut(&ack_seq) {
                *done = true;
            }
        }
        self.ack_notify.notify_waiters();
        true
    }

    fn is_barrier_done_or_closed(&self, target_seq: u64) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed
            || st
                .pending_barriers
                .get(&target_seq)
                .copied()
                .unwrap_or(false)
    }

    fn remove_barrier(&self, target_seq: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending_barriers.remove(&target_seq);
    }

    fn mark_closed(&self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            st.queue.clear();
            st.tail_overflow = None;
        }
        self.outbox_notify.notify_waiters();
        self.ack_notify.notify_waiters();
    }
}

/// Ensures exact barrier entries are always cleaned up from every session on
/// return, timeout, or future cancellation.
struct BarrierCleanupGuard {
    targets: Vec<Arc<RegisteredSession>>,
    target_seq: u64,
}

impl Drop for BarrierCleanupGuard {
    fn drop(&mut self) {
        for target in &self.targets {
            target.remove_barrier(self.target_seq);
        }
    }
}

/// Serializes monotonic `seq` allocation AND per-session outbound enqueueing under
/// a single mutex so higher `seq` events can NEVER overtake lower `seq` events.
struct InvalDispatchState {
    next_inval_seq: u64,
    sessions: HashMap<u64, Arc<RegisteredSession>>,
}

/// Shared coherence coordinator linking [`MountPolicyGuard`], [`ExtendedSftpServer`]
/// sessions, `notify` host filesystem watcher, and `WorkstationSshServer` `exec`
/// pre-drain / post-invalidate barriers.
pub struct SftpCoherenceHub {
    fs: Arc<MountPolicyGuard>,
    writes: Arc<InFlightWriteTracker>,
    next_session_id: AtomicU64,
    dispatch: Mutex<InvalDispatchState>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl SftpCoherenceHub {
    pub fn new(fs: Arc<MountPolicyGuard>) -> Arc<Self> {
        Arc::new(Self {
            fs,
            writes: Arc::new(InFlightWriteTracker::new()),
            next_session_id: AtomicU64::new(1),
            dispatch: Mutex::new(InvalDispatchState {
                next_inval_seq: 1,
                sessions: HashMap::new(),
            }),
            watcher: Mutex::new(None),
        })
    }

    pub fn fs(&self) -> &Arc<MountPolicyGuard> {
        &self.fs
    }

    pub fn writes(&self) -> &Arc<InFlightWriteTracker> {
        &self.writes
    }

    pub fn active_sftp_session_count(&self) -> usize {
        self.dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }

    pub fn current_inval_seq(&self) -> u64 {
        self.dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_inval_seq
            .saturating_sub(1)
    }

    /// Starts (if not already started) the host `notify` watcher and watches
    /// the grant root for `export_name` recursively. Any OS queue overflow or
    /// watcher rescan event immediately emits `"subtree_overflow"`.
    pub fn watch_export(self: &Arc<Self>, export_name: &str) -> Result<(), SftpServerError> {
        let grant = self.fs.get_grant(export_name).ok_or_else(|| {
            SftpServerError::Watcher(format!("grant `{export_name}` is not active"))
        })?;
        let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let weak: Weak<Self> = Arc::downgrade(self);
            let watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
                if let Some(hub) = weak.upgrade() {
                    hub.handle_notify_result(res);
                }
            })
            .map_err(|e| SftpServerError::Watcher(e.to_string()))?;
            *guard = Some(watcher);
        }
        if let Some(watcher) = guard.as_mut() {
            watcher
                .watch(&grant.root, RecursiveMode::Recursive)
                .map_err(|e| SftpServerError::Watcher(e.to_string()))?;
        }
        Ok(())
    }

    /// Stops watching a host directory if the watcher is active.
    pub fn unwatch_path(&self, root: &Path) {
        let mut guard = self.watcher.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(watcher) = guard.as_mut() {
            let _ = watcher.unwatch(root);
        }
    }

    /// Immediately revokes `export_name` in [`MountPolicyGuard`] (invalidating
    /// all open file handles), stops watching its root, and broadcasts a
    /// `"subtree_overflow"` invalidation so guests drop cached dentries.
    pub fn revoke_grant(&self, export_name: &str) -> bool {
        let Some(removed) = self.fs.revoke_grant(export_name) else {
            return false;
        };
        self.unwatch_path(&removed.root);
        let _ = self.broadcast_nonblocking(
            InvalKind::SubtreeOverflow,
            format!("/{export_name}"),
            String::new(),
            String::new(),
        );
        true
    }

    /// Waits for all in-flight guest FUSE/SFTP writes to finish committing
    /// before executing a host command via `ssh workstation`.
    pub async fn pre_ssh_drain(&self, timeout: Duration) -> Result<(), SftpServerError> {
        self.writes.drain(timeout).await
    }

    /// Explicitly emits a `"subtree_overflow"` invalidation event to all connected
    /// SFTP sessions (used by OS watcher rescan/overflow paths and deterministic tests).
    pub fn emit_watcher_overflow(&self, subtree_virtual_path: impl Into<String>) -> u64 {
        self.broadcast_nonblocking(
            InvalKind::SubtreeOverflow,
            subtree_virtual_path.into(),
            String::new(),
            String::new(),
        )
    }

    /// Pushes change-journal invalidations to all connected SFTP sessions and
    /// awaits exact `barrier-ack@openssh.ext` for the final emitted `seq` from
    /// every connected session before returning.
    ///
    /// `seq` allocation, per-session outbound enqueueing, and exact barrier
    /// registration are all serialized under the SAME `dispatch` mutex so higher
    /// `seq` watcher events can NEVER overtake lower `seq` barrier events or
    /// prematurely satisfy an unacknowledged barrier.
    pub async fn post_ssh_invalidate(
        &self,
        changed_paths: &[String],
        overflow_subtree: Option<&str>,
        timeout: Duration,
    ) -> Result<u64, SftpServerError> {
        let (target_seq, targets) = {
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            let mut events = Vec::new();
            for p in changed_paths {
                let (parent, name) = split_virtual_parent_and_name(p);
                let seq = dispatch.next_inval_seq;
                dispatch.next_inval_seq = dispatch.next_inval_seq.saturating_add(1);
                events.push(NotifyInvalPayload {
                    seq,
                    kind: InvalKind::Entry,
                    path: p.clone(),
                    parent,
                    name,
                });
            }
            if let Some(sub) = overflow_subtree {
                let seq = dispatch.next_inval_seq;
                dispatch.next_inval_seq = dispatch.next_inval_seq.saturating_add(1);
                events.push(NotifyInvalPayload {
                    seq,
                    kind: InvalKind::SubtreeOverflow,
                    path: sub.to_string(),
                    parent: String::new(),
                    name: String::new(),
                });
            }
            // Guarantee at least one monotonic invalidation event so SSH exec barriers
            // always force a client cache-coherence round-trip when sessions exist.
            if events.is_empty() {
                let seq = dispatch.next_inval_seq;
                dispatch.next_inval_seq = dispatch.next_inval_seq.saturating_add(1);
                events.push(NotifyInvalPayload {
                    seq,
                    kind: InvalKind::SubtreeOverflow,
                    path: "/".to_string(),
                    parent: String::new(),
                    name: String::new(),
                });
            }

            let target_seq = events.last().map(|e| e.seq).unwrap_or(0);
            let mut live_targets = Vec::with_capacity(dispatch.sessions.len());
            for sess in dispatch.sessions.values() {
                if sess.enqueue_barrier(&events, target_seq) {
                    live_targets.push(Arc::clone(sess));
                }
            }
            (target_seq, live_targets)
        };

        for target in &targets {
            target.outbox_notify.notify_one();
        }

        if targets.is_empty() {
            return Ok(target_seq);
        }

        let guard = BarrierCleanupGuard {
            targets,
            target_seq,
        };
        let deadline = tokio::time::Instant::now() + timeout;

        // Await exact `barrier-ack@openssh.ext` for `target_seq` from every live session.
        for target in &guard.targets {
            loop {
                let notified = target.ack_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if target.is_barrier_done_or_closed(target_seq) {
                    break;
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(SftpServerError::BarrierAckTimeout(timeout, target_seq));
                }
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(remaining) => {
                        if target.is_barrier_done_or_closed(target_seq) {
                            break;
                        }
                        return Err(SftpServerError::BarrierAckTimeout(timeout, target_seq));
                    }
                }
            }
        }

        Ok(target_seq)
    }

    fn handle_notify_result(&self, res: notify::Result<Event>) {
        match res {
            Err(_) => {
                let _ = self.emit_watcher_overflow("/");
            }
            Ok(event) => {
                if event.need_rescan() {
                    let subtree = event
                        .paths
                        .first()
                        .and_then(|p| self.fs.host_path_to_virtual(p))
                        .unwrap_or_else(|| "/".to_string());
                    let _ = self.emit_watcher_overflow(subtree);
                    return;
                }
                let kind = match event.kind {
                    EventKind::Create(_) | EventKind::Remove(_) => InvalKind::Entry,
                    EventKind::Modify(notify::event::ModifyKind::Name(_)) => InvalKind::Entry,
                    EventKind::Modify(_) => InvalKind::Inode,
                    _ => return,
                };
                for path in &event.paths {
                    if let Some(vpath) = self.fs.host_path_to_virtual(path) {
                        let (parent, name) = split_virtual_parent_and_name(&vpath);
                        let _ = self.broadcast_nonblocking(kind, vpath, parent, name);
                    }
                }
            }
        }
    }

    fn broadcast_nonblocking(
        &self,
        kind: InvalKind,
        path: String,
        parent: String,
        name: String,
    ) -> u64 {
        let mut notify_list = Vec::new();
        let seq = {
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            let seq = dispatch.next_inval_seq;
            dispatch.next_inval_seq = dispatch.next_inval_seq.saturating_add(1);
            let payload = NotifyInvalPayload {
                seq,
                kind,
                path,
                parent,
                name,
            };
            for sess in dispatch.sessions.values() {
                if sess.enqueue_nonblocking(payload.clone()) {
                    notify_list.push(Arc::clone(&sess.outbox_notify));
                }
            }
            seq
        };
        for n in notify_list {
            n.notify_one();
        }
        seq
    }

    fn register_session(&self) -> (u64, Arc<RegisteredSession>) {
        let id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        let session = RegisteredSession::new();
        {
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            dispatch.sessions.insert(id, Arc::clone(&session));
        }
        (id, session)
    }

    fn unregister_session(&self, id: u64) {
        let removed = {
            let mut dispatch = self.dispatch.lock().unwrap_or_else(|e| e.into_inner());
            dispatch.sessions.remove(&id)
        };
        if let Some(sess) = removed {
            sess.mark_closed();
        }
    }
}

// ---------------------------------------------------------------------------
// ExtendedSftpServer
// ---------------------------------------------------------------------------

struct DirHandleState {
    export_name: String,
    generation: u64,
    entries: Vec<FsDirEntry>,
    cursor: usize,
}

/// Pure-Rust SFTP v3 + Berth extensions server operating over any async byte stream
/// (such as a `russh::ChannelStream`).
pub struct ExtendedSftpServer {
    hub: Arc<SftpCoherenceHub>,
    force_read_only: bool,
    max_readdirplus_reply_bytes: usize,
}

impl ExtendedSftpServer {
    pub fn new(hub: Arc<SftpCoherenceHub>, force_read_only: bool) -> Self {
        Self {
            hub,
            force_read_only,
            max_readdirplus_reply_bytes: MAX_READDIRPLUS_REPLY_BYTES,
        }
    }

    /// Overrides the single-reply size cap for `readdirplus@openssh.ext` (clamped
    /// to [`MAX_SFTP_PACKET_BYTES`], primarily for deterministic cap-fallback tests).
    pub fn with_max_readdirplus_reply_bytes(mut self, max_bytes: usize) -> Self {
        self.max_readdirplus_reply_bytes = max_bytes.min(MAX_SFTP_PACKET_BYTES);
        self
    }

    /// Serves a single SFTP session until EOF or transport error, multiplexing
    /// normal SFTP replies and unsolicited `notify-inval@openssh.ext` pushes
    /// onto the stream without mid-frame interleaving.
    ///
    /// Session registration with [`SftpCoherenceHub`] happens strictly AFTER
    /// `SSH_FXP_VERSION` has been written and flushed so no unsolicited
    /// `notify-inval@openssh.ext` frame can ever precede the handshake reply.
    pub async fn serve_stream<S>(self, stream: S) -> Result<(), SftpServerError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);

        // Phase 1: Complete SFTP v3 INIT -> VERSION handshake before registering with
        // the coherence hub so early watcher pushes can never arrive ahead of VERSION.
        loop {
            match read_sftp_packet(&mut reader).await {
                Ok(Some((SSH_FXP_INIT, mut payload))) => {
                    let _client_ver = read_u32(&mut payload).unwrap_or(SFTP_PROTOCOL_VERSION);
                    let ver_pkt = encode_version_packet();
                    write_raw_sftp_frame(&mut writer, &ver_pkt).await?;
                    break;
                }
                Ok(Some((_pkt_type, mut payload))) => {
                    let id = read_u32(&mut payload).unwrap_or(0);
                    let err_pkt =
                        encode_status_packet(id, SSH_FX_BAD_MESSAGE, "SSH_FXP_INIT required first");
                    write_raw_sftp_frame(&mut writer, &err_pkt).await?;
                }
                Ok(None) => return Ok(()),
                Err(e) => return Err(e),
            }
        }

        // Phase 2: Register session ONLY AFTER `SSH_FXP_VERSION` is written & flushed.
        let (session_id, session) = self.hub.register_session();
        let (reply_tx, mut reply_rx) = mpsc::channel::<Bytes>(256);
        let session_for_writer = Arc::clone(&session);

        let writer_task = tokio::spawn(async move {
            loop {
                // Prioritize ready RPC replies so watcher bursts never starve responses.
                if let Ok(frame) = reply_rx.try_recv() {
                    if write_raw_sftp_frame(&mut writer, &frame).await.is_err() {
                        break;
                    }
                    continue;
                }

                // Register outbox wakeup BEFORE popping so no concurrent enqueue is missed.
                let outbox_notified = session_for_writer.outbox_notify.notified();
                tokio::pin!(outbox_notified);
                outbox_notified.as_mut().enable();

                if let Some(ev) = session_for_writer.pop_next_inval() {
                    let pkt = encode_notify_inval_packet(&ev);
                    if write_raw_sftp_frame(&mut writer, &pkt).await.is_err() {
                        break;
                    }
                    continue;
                }

                tokio::select! {
                    biased;
                    maybe_reply = reply_rx.recv() => {
                        match maybe_reply {
                            Some(frame) => {
                                if write_raw_sftp_frame(&mut writer, &frame).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = outbox_notified => {}
                }
            }
            session_for_writer.mark_closed();
            let _ = writer.shutdown().await;
        });

        let state = Arc::new(SessionState {
            hub: Arc::clone(&self.hub),
            force_read_only: self.force_read_only,
            max_readdirplus_reply_bytes: self.max_readdirplus_reply_bytes,
            session: Arc::clone(&session),
            open_files: Mutex::new(HashSet::new()),
            next_dir_id: AtomicU64::new(1),
            open_dirs: Mutex::new(HashMap::new()),
            fallback_dir_cache: Mutex::new(HashMap::new()),
        });

        let request_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SFTP_REQUESTS));
        // Secondary bound for tasks queued behind the active worker semaphore so
        // the reader loop never stalls on a saturated worker pool before reading
        // subsequent `barrier-ack@openssh.ext` control frames.
        let queued_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SFTP_REQUESTS * 2));
        let mut inflight: JoinSet<()> = JoinSet::new();
        let mut handle_fences: HashMap<Vec<u8>, HandleOrderFence> = HashMap::new();

        let result = loop {
            // Reap completed handler tasks without cancelling `read_sftp_packet` (not cancel-safe).
            while inflight.try_join_next().is_some() {}

            match read_sftp_packet(&mut reader).await {
                Ok(Some((pkt_type, payload))) => {
                    // Handle pure in-memory control packets (`INIT`, `barrier-ack@openssh.ext`)
                    // immediately inline without acquiring a worker permit so slow cloud/disk I/O
                    // can never head-of-line block cache-coherence barrier acknowledgments.
                    if is_fast_path_packet(pkt_type, &payload) {
                        let reply = state.dispatch_fast_path(pkt_type, payload);
                        if reply_tx.send(reply).await.is_err() {
                            break Ok(());
                        }
                        continue;
                    }

                    if reply_tx.is_closed() {
                        break Ok(());
                    }

                    // Acquire in-flight write guard SYNCHRONOUSLY before spawning so
                    // `pre_ssh_drain()` can never race ahead of an already-received mutation.
                    let write_guard = if packet_may_mutate(pkt_type, &payload, self.force_read_only)
                    {
                        Some(self.hub.writes.begin_write())
                    } else {
                        None
                    };

                    // Preserve SFTP v3 §6.1 per-handle ordering: mutating ops (`WRITE`,
                    // `FSETSTAT`, `FSYNC`, `READDIR`, `CLOSE`) serialize strictly in
                    // receive order on the same handle while concurrent `READ`/`FSTAT`
                    // ops on the same handle and all ops on distinct handles run in parallel.
                    let order_ticket =
                        schedule_handle_order(&mut handle_fences, pkt_type, &payload);

                    let Ok(queue_permit) = Arc::clone(&queued_sem).acquire_owned().await else {
                        break Ok(());
                    };
                    let request_sem_task = Arc::clone(&request_sem);
                    let state_task = Arc::clone(&state);
                    let reply_tx_task = reply_tx.clone();
                    inflight.spawn(async move {
                        let _queue_permit = queue_permit;
                        let _write_guard = write_guard;
                        let _order_guard = order_ticket.wait_turn().await;
                        let Ok(_permit) = request_sem_task.acquire_owned().await else {
                            return;
                        };
                        let reply = state_task.dispatch(pkt_type, payload).await;
                        drop(_order_guard);
                        let _ = reply_tx_task.send(reply).await;
                    });
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };

        // Drain all active handler tasks before closing leftover file handles or unregistering.
        while inflight.join_next().await.is_some() {}

        // Clean up any remaining file handles opened by this SFTP connection off the async runtime.
        let leftover_handles: Vec<FsHandleId> = {
            let mut guard = state.open_files.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().collect()
        };
        if !leftover_handles.is_empty() {
            let fs = Arc::clone(&self.hub.fs);
            let _ = tokio::task::spawn_blocking(move || {
                for fid in leftover_handles {
                    let _ = fs.close(fid);
                }
            })
            .await;
        }
        self.hub.unregister_session(session_id);
        drop(reply_tx);
        let _ = writer_task.await;
        result
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandleOpKind {
    /// Concurrent reads on the same handle (`READ`, `FSTAT`); wait for prior exclusive ops.
    Shared,
    /// Ordered per-handle mutations (`WRITE`, `FSETSTAT`, `READDIR`, `EXT_FSYNC`).
    Exclusive,
    /// Terminal handle release (`CLOSE`): waits for all prior ops and retires fence entry.
    Close,
}

struct HandleOrderFence {
    last_exclusive_done: tokio::sync::watch::Receiver<bool>,
    active_shared: Vec<tokio::sync::oneshot::Receiver<()>>,
}

struct HandleOrderTicket {
    wait_exclusive: Option<tokio::sync::watch::Receiver<bool>>,
    wait_shared: Vec<tokio::sync::oneshot::Receiver<()>>,
    done_exclusive: Option<tokio::sync::watch::Sender<bool>>,
    done_shared: Option<tokio::sync::oneshot::Sender<()>>,
}

struct HandleOrderGuard {
    done_exclusive: Option<tokio::sync::watch::Sender<bool>>,
    _done_shared: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for HandleOrderGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.done_exclusive.take() {
            let _ = tx.send(true);
        }
    }
}

impl HandleOrderTicket {
    fn none() -> Self {
        Self {
            wait_exclusive: None,
            wait_shared: Vec::new(),
            done_exclusive: None,
            done_shared: None,
        }
    }

    async fn wait_turn(mut self) -> HandleOrderGuard {
        if let Some(mut rx) = self.wait_exclusive.take() {
            let _ = rx.wait_for(|&done| done).await;
        }
        for rx in self.wait_shared.drain(..) {
            let _ = rx.await;
        }
        HandleOrderGuard {
            done_exclusive: self.done_exclusive.take(),
            _done_shared: self.done_shared.take(),
        }
    }
}

fn extract_packet_handle_op(pkt_type: u8, payload: &Bytes) -> Option<(Vec<u8>, HandleOpKind)> {
    let mut peek = payload.clone();
    let _req_id = read_u32(&mut peek)?;
    match pkt_type {
        SSH_FXP_READ | SSH_FXP_FSTAT => Some((read_bytes(&mut peek)?, HandleOpKind::Shared)),
        SSH_FXP_WRITE | SSH_FXP_FSETSTAT | SSH_FXP_READDIR => {
            Some((read_bytes(&mut peek)?, HandleOpKind::Exclusive))
        }
        SSH_FXP_CLOSE => Some((read_bytes(&mut peek)?, HandleOpKind::Close)),
        SSH_FXP_EXTENDED => {
            let ext_name = read_string(&mut peek)?;
            if ext_name == EXT_FSYNC {
                Some((read_bytes(&mut peek)?, HandleOpKind::Exclusive))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn schedule_handle_order(
    fences: &mut HashMap<Vec<u8>, HandleOrderFence>,
    pkt_type: u8,
    payload: &Bytes,
) -> HandleOrderTicket {
    let Some((handle, kind)) = extract_packet_handle_op(pkt_type, payload) else {
        return HandleOrderTicket::none();
    };
    match kind {
        HandleOpKind::Shared => {
            let fence = fences.entry(handle).or_insert_with(|| {
                let (_tx, rx) = tokio::sync::watch::channel(true);
                HandleOrderFence {
                    last_exclusive_done: rx,
                    active_shared: Vec::new(),
                }
            });
            // Prune completed shared reads to keep per-handle vector strictly bounded.
            fence.active_shared.retain_mut(|rx| {
                matches!(
                    rx.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                )
            });
            let (tx, rx) = tokio::sync::oneshot::channel();
            fence.active_shared.push(rx);
            HandleOrderTicket {
                wait_exclusive: Some(fence.last_exclusive_done.clone()),
                wait_shared: Vec::new(),
                done_exclusive: None,
                done_shared: Some(tx),
            }
        }
        HandleOpKind::Exclusive => {
            let (tx, rx) = tokio::sync::watch::channel(false);
            if let Some(fence) = fences.get_mut(&handle) {
                let prev_excl = std::mem::replace(&mut fence.last_exclusive_done, rx);
                let prev_shared = std::mem::take(&mut fence.active_shared);
                HandleOrderTicket {
                    wait_exclusive: Some(prev_excl),
                    wait_shared: prev_shared,
                    done_exclusive: Some(tx),
                    done_shared: None,
                }
            } else {
                fences.insert(
                    handle,
                    HandleOrderFence {
                        last_exclusive_done: rx,
                        active_shared: Vec::new(),
                    },
                );
                HandleOrderTicket {
                    wait_exclusive: None,
                    wait_shared: Vec::new(),
                    done_exclusive: Some(tx),
                    done_shared: None,
                }
            }
        }
        HandleOpKind::Close => {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            if let Some(fence) = fences.remove(&handle) {
                HandleOrderTicket {
                    wait_exclusive: Some(fence.last_exclusive_done),
                    wait_shared: fence.active_shared,
                    done_exclusive: Some(tx),
                    done_shared: None,
                }
            } else {
                HandleOrderTicket {
                    wait_exclusive: None,
                    wait_shared: Vec::new(),
                    done_exclusive: Some(tx),
                    done_shared: None,
                }
            }
        }
    }
}

/// Returns true for pure in-memory control frames that bypass the worker semaphore
/// and run inline on the SFTP reader loop.
fn is_fast_path_packet(pkt_type: u8, payload: &Bytes) -> bool {
    if pkt_type == SSH_FXP_INIT {
        return true;
    }
    if pkt_type == SSH_FXP_EXTENDED {
        let mut peek = payload.clone();
        if read_u32(&mut peek).is_some()
            && let Some(ext_name) = read_string(&mut peek)
        {
            return ext_name == EXT_BARRIER_ACK;
        }
    }
    false
}

/// Returns true if an incoming SFTP packet may mutate host filesystem state and must
/// therefore hold an [`InFlightWriteGuard`] from receipt until completion.
fn packet_may_mutate(pkt_type: u8, payload: &Bytes, force_read_only: bool) -> bool {
    if force_read_only {
        return false;
    }
    match pkt_type {
        SSH_FXP_WRITE | SSH_FXP_SETSTAT | SSH_FXP_FSETSTAT | SSH_FXP_REMOVE | SSH_FXP_MKDIR
        | SSH_FXP_RMDIR | SSH_FXP_RENAME | SSH_FXP_SYMLINK => true,
        SSH_FXP_OPEN => {
            let mut peek = payload.clone();
            if read_u32(&mut peek).is_some()
                && read_string(&mut peek).is_some()
                && let Some(pflags) = read_u32(&mut peek)
            {
                (pflags
                    & (SSH_FXF_WRITE
                        | SSH_FXF_APPEND
                        | SSH_FXF_CREAT
                        | SSH_FXF_TRUNC
                        | SSH_FXF_EXCL))
                    != 0
            } else {
                false
            }
        }
        SSH_FXP_EXTENDED => {
            let mut peek = payload.clone();
            if read_u32(&mut peek).is_some()
                && let Some(ext_name) = read_string(&mut peek)
            {
                matches!(
                    ext_name.as_str(),
                    EXT_POSIX_RENAME | EXT_HARDLINK | EXT_FSYNC
                )
            } else {
                false
            }
        }
        _ => false,
    }
}

struct CachedFallbackDir {
    export_name: String,
    generation: u64,
    dir_mtime: Option<(i64, u32)>,
    entries: Vec<FsDirEntry>,
    cached_at: std::time::Instant,
}

const FALLBACK_DIR_CACHE_TTL: Duration = Duration::from_secs(5);
const FALLBACK_DIR_CACHE_MAX_ENTRIES: usize = 4;

struct SessionState {
    hub: Arc<SftpCoherenceHub>,
    force_read_only: bool,
    max_readdirplus_reply_bytes: usize,
    session: Arc<RegisteredSession>,
    open_files: Mutex<HashSet<FsHandleId>>,
    next_dir_id: AtomicU64,
    open_dirs: Mutex<HashMap<u64, DirHandleState>>,
    fallback_dir_cache: Mutex<HashMap<String, CachedFallbackDir>>,
}

impl SessionState {
    fn dispatch_fast_path(&self, pkt_type: u8, mut payload: Bytes) -> Bytes {
        if pkt_type == SSH_FXP_INIT {
            let _client_ver = read_u32(&mut payload).unwrap_or(SFTP_PROTOCOL_VERSION);
            return encode_version_packet();
        }
        let Some(id) = read_u32(&mut payload) else {
            return encode_status_packet(0, SSH_FX_BAD_MESSAGE, "missing SFTP request id");
        };
        let Some(ext_name) = read_string(&mut payload) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed EXTENDED request name");
        };
        if ext_name == EXT_BARRIER_ACK {
            self.handle_ext_barrier_ack(id, &mut payload)
        } else {
            encode_status_packet(
                id,
                SSH_FX_OP_UNSUPPORTED,
                &format!("unsupported fast-path SFTP extension `{ext_name}`"),
            )
        }
    }

    async fn dispatch(&self, pkt_type: u8, mut payload: Bytes) -> Bytes {
        if pkt_type == SSH_FXP_INIT {
            let _client_ver = read_u32(&mut payload).unwrap_or(SFTP_PROTOCOL_VERSION);
            return encode_version_packet();
        }

        let Some(id) = read_u32(&mut payload) else {
            return encode_status_packet(0, SSH_FX_BAD_MESSAGE, "missing SFTP request id");
        };

        match pkt_type {
            SSH_FXP_OPEN => self.handle_open(id, &mut payload).await,
            SSH_FXP_CLOSE => self.handle_close(id, &mut payload).await,
            SSH_FXP_READ => self.handle_read(id, &mut payload).await,
            SSH_FXP_WRITE => self.handle_write(id, &mut payload).await,
            SSH_FXP_LSTAT => self.handle_stat(id, &mut payload, false).await,
            SSH_FXP_STAT => self.handle_stat(id, &mut payload, true).await,
            SSH_FXP_FSTAT => self.handle_fstat(id, &mut payload).await,
            SSH_FXP_SETSTAT => self.handle_setstat(id, &mut payload).await,
            SSH_FXP_FSETSTAT => self.handle_fsetstat(id, &mut payload).await,
            SSH_FXP_OPENDIR => self.handle_opendir(id, &mut payload).await,
            SSH_FXP_READDIR => self.handle_readdir(id, &mut payload).await,
            SSH_FXP_REMOVE => self.handle_remove(id, &mut payload).await,
            SSH_FXP_MKDIR => self.handle_mkdir(id, &mut payload).await,
            SSH_FXP_RMDIR => self.handle_rmdir(id, &mut payload).await,
            SSH_FXP_REALPATH => self.handle_realpath(id, &mut payload).await,
            SSH_FXP_RENAME => self.handle_rename(id, &mut payload, false).await,
            SSH_FXP_READLINK => self.handle_readlink(id, &mut payload).await,
            SSH_FXP_SYMLINK => self.handle_symlink(id, &mut payload).await,
            SSH_FXP_EXTENDED => self.handle_extended(id, &mut payload).await,
            _ => encode_status_packet(id, SSH_FX_OP_UNSUPPORTED, "unsupported SFTP packet type"),
        }
    }

    async fn handle_open(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed OPEN path");
        };
        let Some(pflags) = read_u32(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed OPEN pflags");
        };
        let attrs = read_file_attrs(buf).unwrap_or_default();
        let flags = FsOpenFlags {
            read: (pflags & SSH_FXF_READ) != 0 || (pflags & SSH_FXF_WRITE) == 0,
            write: (pflags & SSH_FXF_WRITE) != 0,
            append: (pflags & SSH_FXF_APPEND) != 0,
            create: (pflags & SSH_FXF_CREAT) != 0,
            truncate: (pflags & SSH_FXF_TRUNC) != 0,
            exclusive: (pflags & SSH_FXF_EXCL) != 0,
            mode: attrs.permissions.unwrap_or(0o644),
        };

        if self.force_read_only && flags.mutates_fs() {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }

        let fs = Arc::clone(&self.hub.fs);
        let res = tokio::task::spawn_blocking(move || fs.open(&path, flags)).await;
        match res {
            Ok(Ok(handle)) => {
                self.open_files
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(handle);
                encode_handle_packet(id, &format!("f:{}", handle.0))
            }
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("open join error: {e}")),
        }
    }

    async fn handle_close(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed CLOSE handle");
        };
        if let Some(fid) = parse_file_handle(&handle_str) {
            self.open_files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&fid);
            let fs = Arc::clone(&self.hub.fs);
            match tokio::task::spawn_blocking(move || fs.close(fid)).await {
                Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
                Ok(Err(e)) => encode_fs_error_status(id, &e),
                Err(e) => {
                    encode_status_packet(id, SSH_FX_FAILURE, &format!("close join error: {e}"))
                }
            }
        } else if let Some(did) = parse_dir_handle(&handle_str) {
            let removed = self
                .open_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&did)
                .is_some();
            if removed {
                encode_status_packet(id, SSH_FX_OK, "ok")
            } else {
                encode_status_packet(id, SSH_FX_FAILURE, "invalid directory handle")
            }
        } else {
            encode_status_packet(id, SSH_FX_FAILURE, "invalid handle")
        }
    }

    async fn handle_read(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed READ handle");
        };
        let Some(offset) = read_u64(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed READ offset");
        };
        let Some(len) = read_u32(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed READ len");
        };
        let Some(fid) = parse_file_handle(&handle_str) else {
            return encode_status_packet(id, SSH_FX_FAILURE, "invalid file handle");
        };
        let clamped_len = (len as usize).min(MAX_SFTP_IO_CHUNK_BYTES);
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.read(fid, offset, clamped_len)).await {
            Ok(Ok(data)) if data.is_empty() => encode_status_packet(id, SSH_FX_EOF, "eof"),
            Ok(Ok(data)) => encode_data_packet(id, &data),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("read join error: {e}")),
        }
    }

    async fn handle_write(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed WRITE handle");
        };
        let Some(offset) = read_u64(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed WRITE offset");
        };
        let Some(data) = read_bytes(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed WRITE data");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        if data.len() > MAX_SFTP_IO_CHUNK_BYTES {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "write chunk exceeds 1 MiB limit");
        }
        let Some(fid) = parse_file_handle(&handle_str) else {
            return encode_status_packet(id, SSH_FX_FAILURE, "invalid file handle");
        };
        let expected_len = data.len();
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.write(fid, offset, &data)).await {
            Ok(Ok(written)) if written == expected_len => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Ok(written)) => encode_status_packet(
                id,
                SSH_FX_FAILURE,
                &format!("short write: wrote {written} of {expected_len} bytes"),
            ),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("write join error: {e}")),
        }
    }

    async fn handle_stat(&self, id: u32, buf: &mut Bytes, follow: bool) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed STAT path");
        };
        let fs = Arc::clone(&self.hub.fs);
        let res = tokio::task::spawn_blocking(move || {
            if follow {
                fs.stat(&path)
            } else {
                fs.lstat(&path)
            }
        })
        .await;
        match res {
            Ok(Ok(meta)) => encode_attrs_packet(id, &WireFileAttrs::from_fs_meta(&meta)),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("stat join error: {e}")),
        }
    }

    async fn handle_fstat(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed FSTAT handle");
        };
        let Some(fid) = parse_file_handle(&handle_str) else {
            return encode_status_packet(id, SSH_FX_FAILURE, "invalid file handle");
        };
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.fstat(fid)).await {
            Ok(Ok(meta)) => encode_attrs_packet(id, &WireFileAttrs::from_fs_meta(&meta)),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("fstat join error: {e}")),
        }
    }

    async fn handle_setstat(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed SETSTAT path");
        };
        let Some(attrs) = read_file_attrs(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed SETSTAT attrs");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let fs = Arc::clone(&self.hub.fs);
        let set_attr = attrs.to_set_attr();
        match tokio::task::spawn_blocking(move || fs.setstat(&path, &set_attr)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("setstat join error: {e}")),
        }
    }

    async fn handle_fsetstat(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed FSETSTAT handle");
        };
        let Some(attrs) = read_file_attrs(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed FSETSTAT attrs");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let Some(fid) = parse_file_handle(&handle_str) else {
            return encode_status_packet(id, SSH_FX_FAILURE, "invalid file handle");
        };
        let fs = Arc::clone(&self.hub.fs);
        let set_attr = attrs.to_set_attr();
        match tokio::task::spawn_blocking(move || fs.fsetstat(fid, &set_attr)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => {
                encode_status_packet(id, SSH_FX_FAILURE, &format!("fsetstat join error: {e}"))
            }
        }
    }

    async fn handle_opendir(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed OPENDIR path");
        };

        // Fast path for paginated READDIR fallback right after READDIRPLUS returned
        // OP_UNSUPPORTED (>2 MiB): reuse the already-enumerated snapshot if its
        // grant generation and directory mtime still match within the short TTL!
        let cached_opt = {
            let mut cache = self
                .fallback_dir_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.retain(|_, v| v.cached_at.elapsed() <= FALLBACK_DIR_CACHE_TTL);
            cache.remove(&path)
        };
        if let Some(cached) = cached_opt {
            let fs = Arc::clone(&self.hub.fs);
            let check_path = path.clone();
            let exp_name = cached.export_name.clone();
            let exp_gen = cached.generation;
            let expected_mtime = cached.dir_mtime;
            let valid = tokio::task::spawn_blocking(move || {
                if exp_name != "/" && fs.verify_grant_generation(&exp_name, exp_gen).is_err() {
                    return false;
                }
                match (expected_mtime, fs.stat(&check_path)) {
                    (Some(m), Ok(st)) => (st.mtime_secs, st.mtime_nsecs) == m,
                    _ => false,
                }
            })
            .await
            .unwrap_or(false);
            if valid {
                let did = self.next_dir_id.fetch_add(1, Ordering::Relaxed);
                self.open_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        did,
                        DirHandleState {
                            export_name: cached.export_name,
                            generation: cached.generation,
                            entries: cached.entries,
                            cursor: 0,
                        },
                    );
                return encode_handle_packet(id, &format!("d:{did}"));
            }
        }

        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.readdir_plus(&path)).await {
            Ok(Ok((export_name, generation, entries))) => {
                let did = self.next_dir_id.fetch_add(1, Ordering::Relaxed);
                self.open_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        did,
                        DirHandleState {
                            export_name,
                            generation,
                            entries,
                            cursor: 0,
                        },
                    );
                encode_handle_packet(id, &format!("d:{did}"))
            }
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("opendir join error: {e}")),
        }
    }

    async fn handle_readdir(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed READDIR handle");
        };
        let Some(did) = parse_dir_handle(&handle_str) else {
            return encode_status_packet(id, SSH_FX_FAILURE, "invalid directory handle");
        };
        let check_meta = {
            let dirs = self.open_dirs.lock().unwrap_or_else(|e| e.into_inner());
            let Some(state) = dirs.get(&did) else {
                return encode_status_packet(id, SSH_FX_FAILURE, "invalid directory handle");
            };
            (state.export_name.clone(), state.generation)
        };
        if check_meta.0 != "/" {
            let fs = Arc::clone(&self.hub.fs);
            let (exp_name, expected_gen) = check_meta;
            match tokio::task::spawn_blocking(move || {
                fs.verify_grant_generation(&exp_name, expected_gen)
                    .map(|_| ())
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.open_dirs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&did);
                    return encode_fs_error_status(id, &e);
                }
                Err(e) => {
                    return encode_status_packet(
                        id,
                        SSH_FX_FAILURE,
                        &format!("readdir join error: {e}"),
                    );
                }
            }
        }
        let batch: Option<Vec<FsDirEntry>> = {
            let mut dirs = self.open_dirs.lock().unwrap_or_else(|e| e.into_inner());
            let Some(state) = dirs.get_mut(&did) else {
                return encode_status_packet(id, SSH_FX_FAILURE, "invalid directory handle");
            };
            if state.cursor >= state.entries.len() {
                None
            } else {
                let end = (state.cursor + MAX_READDIR_BATCH).min(state.entries.len());
                let slice = state.entries[state.cursor..end].to_vec();
                state.cursor = end;
                Some(slice)
            }
        };
        match batch {
            Some(entries) => encode_name_packet(id, &entries),
            None => encode_status_packet(id, SSH_FX_EOF, "eof"),
        }
    }

    async fn handle_remove(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed REMOVE path");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.unlink(&path)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("remove join error: {e}")),
        }
    }

    async fn handle_mkdir(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed MKDIR path");
        };
        let attrs = read_file_attrs(buf).unwrap_or_default();
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let mode = attrs.permissions.unwrap_or(0o755);
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.mkdir(&path, mode)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("mkdir join error: {e}")),
        }
    }

    async fn handle_rmdir(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed RMDIR path");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.rmdir(&path)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("rmdir join error: {e}")),
        }
    }

    async fn handle_realpath(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed REALPATH path");
        };
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.realpath_virtual(&path)).await {
            Ok(Ok(norm)) => encode_single_name_packet(id, &norm, &WireFileAttrs::default()),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => {
                encode_status_packet(id, SSH_FX_FAILURE, &format!("realpath join error: {e}"))
            }
        }
    }

    async fn handle_rename(&self, id: u32, buf: &mut Bytes, posix_replace: bool) -> Bytes {
        let Some(old_path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed RENAME oldpath");
        };
        let Some(new_path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed RENAME newpath");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let fs = Arc::clone(&self.hub.fs);
        let res = tokio::task::spawn_blocking(move || {
            if posix_replace {
                fs.posix_rename(&old_path, &new_path)
            } else {
                fs.rename_no_replace(&old_path, &new_path)
            }
        })
        .await;
        match res {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("rename join error: {e}")),
        }
    }

    async fn handle_readlink(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed READLINK path");
        };
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.readlink(&path)).await {
            Ok(Ok(target)) => encode_single_name_packet(id, &target, &WireFileAttrs::default()),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => {
                encode_status_packet(id, SSH_FX_FAILURE, &format!("readlink join error: {e}"))
            }
        }
    }

    async fn handle_symlink(&self, id: u32, buf: &mut Bytes) -> Bytes {
        // Follows draft-ietf-secsh-filexfer-02 / russh-sftp: (linkpath, targetpath).
        let Some(link_path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed SYMLINK linkpath");
        };
        let Some(target_path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed SYMLINK targetpath");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.symlink(&link_path, &target_path)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("symlink join error: {e}")),
        }
    }

    async fn handle_extended(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(ext_name) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed EXTENDED request name");
        };
        match ext_name.as_str() {
            EXT_POSIX_RENAME => self.handle_rename(id, buf, true).await,
            EXT_HARDLINK => self.handle_ext_hardlink(id, buf).await,
            EXT_FSYNC => self.handle_ext_fsync(id, buf).await,
            EXT_STATVFS => self.handle_ext_statvfs(id, buf).await,
            EXT_READDIRPLUS => self.handle_ext_readdirplus(id, buf).await,
            EXT_BARRIER_ACK => self.handle_ext_barrier_ack(id, buf),
            _ => encode_status_packet(
                id,
                SSH_FX_OP_UNSUPPORTED,
                &format!("unsupported SFTP extension `{ext_name}`"),
            ),
        }
    }

    async fn handle_ext_hardlink(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(old_path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed hardlink oldpath");
        };
        let Some(new_path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed hardlink newpath");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.hardlink(&old_path, &new_path)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => {
                encode_status_packet(id, SSH_FX_FAILURE, &format!("hardlink join error: {e}"))
            }
        }
    }

    async fn handle_ext_fsync(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(handle_str) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed fsync handle");
        };
        if self.force_read_only {
            return encode_status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                "workstation is in read-only mode",
            );
        }
        let Some(fid) = parse_file_handle(&handle_str) else {
            return encode_status_packet(id, SSH_FX_FAILURE, "invalid file handle");
        };
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.fsync(fid)).await {
            Ok(Ok(())) => encode_status_packet(id, SSH_FX_OK, "ok"),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("fsync join error: {e}")),
        }
    }

    async fn handle_ext_statvfs(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed statvfs path");
        };
        let fs = Arc::clone(&self.hub.fs);
        match tokio::task::spawn_blocking(move || fs.statvfs(&path)).await {
            Ok(Ok(vfs)) => encode_statvfs_reply(id, &vfs),
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => encode_status_packet(id, SSH_FX_FAILURE, &format!("statvfs join error: {e}")),
        }
    }

    async fn handle_ext_readdirplus(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let Some(path) = read_string(buf) else {
            return encode_status_packet(id, SSH_FX_BAD_MESSAGE, "malformed readdirplus path");
        };
        let max_entries = if buf.remaining() >= 4 {
            read_u32(buf).map(|v| v as usize)
        } else {
            None
        };
        let max_reply_bytes = self.max_readdirplus_reply_bytes;
        let fs = Arc::clone(&self.hub.fs);
        let cache_path = path.clone();
        match tokio::task::spawn_blocking(move || {
            let dir_mtime = fs
                .stat(&path)
                .ok()
                .map(|st| (st.mtime_secs, st.mtime_nsecs));
            fs.readdir_plus(&path)
                .map(|(export, generation, entries)| (export, generation, entries, dir_mtime))
        })
        .await
        {
            Ok(Ok((export_name, generation, mut entries, dir_mtime))) => {
                if let Some(limit) = max_entries {
                    entries.truncate(limit);
                }
                match try_encode_readdirplus_reply_capped(id, &entries, max_reply_bytes) {
                    Some(packet) => packet,
                    None => {
                        if max_entries.is_none() {
                            let mut cache = self
                                .fallback_dir_cache
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            cache.retain(|_, v| v.cached_at.elapsed() <= FALLBACK_DIR_CACHE_TTL);
                            while cache.len() >= FALLBACK_DIR_CACHE_MAX_ENTRIES {
                                if let Some(oldest_key) = cache
                                    .iter()
                                    .min_by_key(|(_, v)| v.cached_at)
                                    .map(|(k, _)| k.clone())
                                {
                                    cache.remove(&oldest_key);
                                } else {
                                    break;
                                }
                            }
                            cache.insert(
                                cache_path,
                                CachedFallbackDir {
                                    export_name,
                                    generation,
                                    dir_mtime,
                                    entries,
                                    cached_at: std::time::Instant::now(),
                                },
                            );
                        }
                        encode_status_packet(
                            id,
                            SSH_FX_OP_UNSUPPORTED,
                            "directory exceeds readdirplus single-reply size cap; use paginated READDIR",
                        )
                    }
                }
            }
            Ok(Err(e)) => encode_fs_error_status(id, &e),
            Err(e) => {
                encode_status_packet(id, SSH_FX_FAILURE, &format!("readdirplus join error: {e}"))
            }
        }
    }

    fn handle_ext_barrier_ack(&self, id: u32, buf: &mut Bytes) -> Bytes {
        let seq = if buf.remaining() == 8 {
            read_u64(buf)
        } else if let Some(json_str) = read_string(buf) {
            #[derive(Deserialize)]
            struct BarrierAckJson {
                seq: u64,
            }
            serde_json::from_str::<BarrierAckJson>(&json_str)
                .ok()
                .map(|j| j.seq)
        } else {
            None
        };

        let Some(seq) = seq else {
            return encode_status_packet(
                id,
                SSH_FX_BAD_MESSAGE,
                "malformed barrier-ack@openssh.ext seq",
            );
        };
        if !self.session.record_barrier_ack(seq) {
            return encode_status_packet(
                id,
                SSH_FX_BAD_MESSAGE,
                "barrier-ack@openssh.ext seq has not been dispatched",
            );
        }
        encode_status_packet(id, SSH_FX_OK, "ok")
    }
}

// ---------------------------------------------------------------------------
// SFTP Wire Encoding / Decoding Helpers (public for tests & companions)
// ---------------------------------------------------------------------------

pub async fn read_sftp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(u8, Bytes)>, SftpServerError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(SftpServerError::from(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SFTP_PACKET_BYTES {
        return Err(SftpServerError::Protocol(format!(
            "SFTP packet length {len} outside bounds 1..={MAX_SFTP_PACKET_BYTES}"
        )));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let pkt_type = body[0];
    let payload = Bytes::from(body).slice(1..);
    Ok(Some((pkt_type, payload)))
}

pub async fn write_raw_sftp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), SftpServerError> {
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

pub fn frame_sftp_packet(pkt_type: u8, payload: &[u8]) -> Bytes {
    let total = 1usize + payload.len();
    let mut out = BytesMut::with_capacity(4 + total);
    out.put_u32(total as u32);
    out.put_u8(pkt_type);
    out.put_slice(payload);
    out.freeze()
}

pub fn encode_version_packet() -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(SFTP_PROTOCOL_VERSION);
    for (name, ver) in [
        (EXT_POSIX_RENAME, "1"),
        (EXT_HARDLINK, "1"),
        (EXT_FSYNC, "1"),
        (EXT_STATVFS, "2"),
        (EXT_READDIRPLUS, "1"),
        (EXT_NOTIFY_INVAL, "1"),
        (EXT_BARRIER_ACK, "1"),
    ] {
        put_string(&mut payload, name);
        put_string(&mut payload, ver);
    }
    frame_sftp_packet(SSH_FXP_VERSION, &payload)
}

pub fn encode_status_packet(id: u32, code: u32, message: &str) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    payload.put_u32(code);
    put_string(&mut payload, message);
    put_string(&mut payload, "en-US");
    frame_sftp_packet(SSH_FXP_STATUS, &payload)
}

pub fn encode_handle_packet(id: u32, handle: &str) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    put_string(&mut payload, handle);
    frame_sftp_packet(SSH_FXP_HANDLE, &payload)
}

pub fn encode_data_packet(id: u32, data: &[u8]) -> Bytes {
    let mut payload = BytesMut::with_capacity(8 + data.len());
    payload.put_u32(id);
    payload.put_u32(data.len() as u32);
    payload.put_slice(data);
    frame_sftp_packet(SSH_FXP_DATA, &payload)
}

pub fn encode_attrs_packet(id: u32, attrs: &WireFileAttrs) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    put_file_attrs(&mut payload, attrs);
    frame_sftp_packet(SSH_FXP_ATTRS, &payload)
}

pub fn encode_name_packet(id: u32, entries: &[FsDirEntry]) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    payload.put_u32(entries.len() as u32);
    for entry in entries {
        put_string(&mut payload, &entry.name);
        put_string(&mut payload, &entry.name);
        put_file_attrs(&mut payload, &WireFileAttrs::from_fs_meta(&entry.meta));
    }
    frame_sftp_packet(SSH_FXP_NAME, &payload)
}

pub fn encode_single_name_packet(id: u32, name: &str, attrs: &WireFileAttrs) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    payload.put_u32(1);
    put_string(&mut payload, name);
    put_string(&mut payload, name);
    put_file_attrs(&mut payload, attrs);
    frame_sftp_packet(SSH_FXP_NAME, &payload)
}

pub fn encode_statvfs_reply(id: u32, vfs: &FsStatVfs) -> Bytes {
    let mut payload = BytesMut::with_capacity(4 + 11 * 8);
    payload.put_u32(id);
    payload.put_u64(vfs.bsize);
    payload.put_u64(vfs.frsize);
    payload.put_u64(vfs.blocks);
    payload.put_u64(vfs.bfree);
    payload.put_u64(vfs.bavail);
    payload.put_u64(vfs.files);
    payload.put_u64(vfs.ffree);
    payload.put_u64(vfs.favail);
    payload.put_u64(vfs.fsid);
    payload.put_u64(vfs.flag);
    payload.put_u64(vfs.namemax);
    frame_sftp_packet(SSH_FXP_EXTENDED_REPLY, &payload)
}

pub fn decode_statvfs_reply(buf: &mut Bytes) -> Option<(u32, FsStatVfs)> {
    let id = read_u32(buf)?;
    Some((
        id,
        FsStatVfs {
            bsize: read_u64(buf)?,
            frsize: read_u64(buf)?,
            blocks: read_u64(buf)?,
            bfree: read_u64(buf)?,
            bavail: read_u64(buf)?,
            files: read_u64(buf)?,
            ffree: read_u64(buf)?,
            favail: read_u64(buf)?,
            fsid: read_u64(buf)?,
            flag: read_u64(buf)?,
            namemax: read_u64(buf)?,
        },
    ))
}

pub fn encode_readdirplus_reply(id: u32, entries: &[FsDirEntry]) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    payload.put_u32(entries.len() as u32);
    for entry in entries {
        put_string(&mut payload, &entry.name);
        put_file_attrs(&mut payload, &WireFileAttrs::from_fs_meta(&entry.meta));
    }
    frame_sftp_packet(SSH_FXP_EXTENDED_REPLY, &payload)
}

/// Encodes a `readdirplus@openssh.ext` reply if and only if the SFTP packet body
/// (`1 + payload.len()`) stays within `max_body_bytes`; otherwise returns `None`
/// immediately without allocating an oversized packet.
pub fn try_encode_readdirplus_reply_capped(
    id: u32,
    entries: &[FsDirEntry],
    max_body_bytes: usize,
) -> Option<Bytes> {
    if max_body_bytes < 9 {
        return None;
    }
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    payload.put_u32(entries.len() as u32);
    for entry in entries {
        put_string(&mut payload, &entry.name);
        put_file_attrs(&mut payload, &WireFileAttrs::from_fs_meta(&entry.meta));
        if 1usize.saturating_add(payload.len()) > max_body_bytes {
            return None;
        }
    }
    Some(frame_sftp_packet(SSH_FXP_EXTENDED_REPLY, &payload))
}

pub fn decode_readdirplus_reply(buf: &mut Bytes) -> Option<(u32, Vec<WireDirEntry>)> {
    let id = read_u32(buf)?;
    let count = read_u32(buf)? as usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let name = read_string(buf)?;
        let attrs = read_file_attrs(buf)?;
        out.push(WireDirEntry { name, attrs });
    }
    Some((id, out))
}

/// Encodes an unsolicited server-push `notify-inval@openssh.ext` frame
/// (`SSH_FXP_EXTENDED`, `request_id = 0`).
pub fn encode_notify_inval_packet(ev: &NotifyInvalPayload) -> Bytes {
    let json = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
    let mut payload = BytesMut::new();
    payload.put_u32(0); // reserved server-push id
    put_string(&mut payload, EXT_NOTIFY_INVAL);
    put_string(&mut payload, &json);
    frame_sftp_packet(SSH_FXP_EXTENDED, &payload)
}

/// Decodes a server-pushed `notify-inval@openssh.ext` packet payload (after `pkt_type`).
pub fn decode_notify_inval_payload(buf: &mut Bytes) -> Option<NotifyInvalPayload> {
    let _id = read_u32(buf)?;
    let ext = read_string(buf)?;
    if ext != EXT_NOTIFY_INVAL {
        return None;
    }
    let json = read_string(buf)?;
    serde_json::from_str(&json).ok()
}

/// Encodes a client `barrier-ack@openssh.ext` extended request packet.
pub fn encode_barrier_ack_request(id: u32, seq: u64) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32(id);
    put_string(&mut payload, EXT_BARRIER_ACK);
    payload.put_u64(seq);
    frame_sftp_packet(SSH_FXP_EXTENDED, &payload)
}

pub fn put_string(buf: &mut BytesMut, s: &str) {
    buf.put_u32(s.len() as u32);
    buf.put_slice(s.as_bytes());
}

pub fn put_file_attrs(buf: &mut BytesMut, attrs: &WireFileAttrs) {
    let mut flags: u32 = 0;
    if attrs.size.is_some() {
        flags |= SSH_FILEXFER_ATTR_SIZE;
    }
    if attrs.uid.is_some() && attrs.gid.is_some() {
        flags |= SSH_FILEXFER_ATTR_UIDGID;
    }
    if attrs.permissions.is_some() {
        flags |= SSH_FILEXFER_ATTR_PERMISSIONS;
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        flags |= SSH_FILEXFER_ATTR_ACMODTIME;
    }
    if !attrs.extended.is_empty() {
        flags |= SSH_FILEXFER_ATTR_EXTENDED;
    }
    buf.put_u32(flags);
    if let Some(size) = attrs.size {
        buf.put_u64(size);
    }
    if let (Some(uid), Some(gid)) = (attrs.uid, attrs.gid) {
        buf.put_u32(uid);
        buf.put_u32(gid);
    }
    if let Some(perm) = attrs.permissions {
        buf.put_u32(perm);
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        buf.put_u32(attrs.atime.unwrap_or(0));
        buf.put_u32(attrs.mtime.unwrap_or(0));
    }
    if !attrs.extended.is_empty() {
        buf.put_u32(attrs.extended.len() as u32);
        for (k, v) in &attrs.extended {
            put_string(buf, k);
            put_string(buf, v);
        }
    }
}

pub fn read_u32(buf: &mut Bytes) -> Option<u32> {
    if buf.remaining() < 4 {
        return None;
    }
    Some(buf.get_u32())
}

pub fn read_u64(buf: &mut Bytes) -> Option<u64> {
    if buf.remaining() < 8 {
        return None;
    }
    Some(buf.get_u64())
}

pub fn read_bytes(buf: &mut Bytes) -> Option<Vec<u8>> {
    let len = read_u32(buf)? as usize;
    if buf.remaining() < len {
        return None;
    }
    let slice = buf.split_to(len);
    Some(slice.to_vec())
}

pub fn read_string(buf: &mut Bytes) -> Option<String> {
    let bytes = read_bytes(buf)?;
    String::from_utf8(bytes).ok()
}

pub fn read_file_attrs(buf: &mut Bytes) -> Option<WireFileAttrs> {
    let flags = read_u32(buf)?;
    let mut attrs = WireFileAttrs::default();
    if (flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
        attrs.size = Some(read_u64(buf)?);
    }
    if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
        attrs.uid = Some(read_u32(buf)?);
        attrs.gid = Some(read_u32(buf)?);
    }
    if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
        attrs.permissions = Some(read_u32(buf)?);
    }
    if (flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
        attrs.atime = Some(read_u32(buf)?);
        attrs.mtime = Some(read_u32(buf)?);
    }
    if (flags & SSH_FILEXFER_ATTR_EXTENDED) != 0 {
        let count = read_u32(buf)? as usize;
        for _ in 0..count.min(64) {
            let k = read_string(buf)?;
            let v = read_string(buf)?;
            attrs.extended.insert(k, v);
        }
    }
    Some(attrs)
}

fn encode_fs_error_status(id: u32, err: &FsError) -> Bytes {
    let code = match err.kind {
        FsErrorKind::NotFound => SSH_FX_NO_SUCH_FILE,
        FsErrorKind::PermissionDenied | FsErrorKind::ReadOnly | FsErrorKind::Revoked => {
            SSH_FX_PERMISSION_DENIED
        }
        FsErrorKind::NotSupported => SSH_FX_OP_UNSUPPORTED,
        FsErrorKind::InvalidInput => SSH_FX_BAD_MESSAGE,
        _ => SSH_FX_FAILURE,
    };
    encode_status_packet(id, code, &err.to_string())
}

fn parse_file_handle(s: &str) -> Option<FsHandleId> {
    s.strip_prefix("f:")?.parse::<u64>().ok().map(FsHandleId)
}

fn parse_dir_handle(s: &str) -> Option<u64> {
    s.strip_prefix("d:")?.parse::<u64>().ok()
}

fn split_virtual_parent_and_name(vpath: &str) -> (String, String) {
    let trimmed = vpath.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return ("/".to_string(), String::new());
    }
    match trimmed.rfind('/') {
        Some(0) => ("/".to_string(), trimmed[1..].to_string()),
        Some(idx) => (trimmed[..idx].to_string(), trimmed[idx + 1..].to_string()),
        None => ("/".to_string(), trimmed.to_string()),
    }
}
