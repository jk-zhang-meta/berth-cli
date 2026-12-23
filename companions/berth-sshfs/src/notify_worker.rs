//! Dedicated anti-deadlock FUSE invalidation notification worker.
//!
//! Runs on its own async task, consumes server-push `notify-inval@openssh.ext`
//! events from a bounded channel, releases the [`InodeTable`] mutex BEFORE
//! invoking any kernel `FUSE_NOTIFY_INVAL_*` call, enforces per-notification
//! timeouts, expands `subtree_overflow` events across the cached prefix, and
//! sends `barrier-ack@openssh.ext` STRICTLY AFTER kernel invalidation completes.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::watch;
use tracing::{debug, error, trace, warn};

use crate::cache::{InodeTable, InvalPlan};
use crate::sftp_client::{BarrierAckSender, NotifyReceiver};
use crate::sftp_wire::{InvalKind, InvalNotification};

/// Default per-kernel-notification timeout to guard against wedged mounts.
pub const DEFAULT_PER_NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);

/// Default timeout for sending `barrier-ack@openssh.ext` back over SFTP.
pub const DEFAULT_BARRIER_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned by [`FuseNotifier`].
#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("FUSE mount aborted (errno {0})")]
    Aborted(i32),
    #[error("kernel notification timed out")]
    Timeout,
    #[error("kernel notification I/O error: {0}")]
    Io(#[from] io::Error),
}

impl NotifyError {
    #[must_use]
    pub fn is_abort(&self) -> bool {
        match self {
            Self::Aborted(_) => true,
            Self::Io(e) => matches!(
                e.raw_os_error(),
                Some(libc::ENODEV | libc::ENOTCONN | libc::ECONNABORTED | libc::ESHUTDOWN)
            ),
            Self::Timeout => false,
        }
    }

    /// Returns `true` for benign `ENOENT` (entry or inode not cached / already evicted in kernel).
    #[must_use]
    pub fn is_benign_enoent(&self) -> bool {
        matches!(self, Self::Io(e) if e.raw_os_error() == Some(libc::ENOENT))
    }
}

/// Trait abstracting Linux kernel `/dev/fuse` reverse invalidation calls.
///
/// Implemented by the real `/dev/fuse` writer (via `spawn_blocking`) and by
/// deterministic in-process mocks for deadlock and ordering tests.
pub trait FuseNotifier: Send + Sync + 'static {
    fn inval_inode(
        &self,
        ino: u64,
        off: i64,
        len: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>>;

    fn inval_entry(
        &self,
        parent: u64,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>>;

    fn notify_delete(
        &self,
        parent: u64,
        child: u64,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>>;
}

/// Configuration for [`NotifyWorker`].
#[derive(Debug, Clone)]
pub struct NotifyWorkerConfig {
    pub per_notify_timeout: Duration,
    pub barrier_ack_timeout: Duration,
}

impl Default for NotifyWorkerConfig {
    fn default() -> Self {
        Self {
            per_notify_timeout: DEFAULT_PER_NOTIFY_TIMEOUT,
            barrier_ack_timeout: DEFAULT_BARRIER_ACK_TIMEOUT,
        }
    }
}

/// Observable atomic metrics for [`NotifyWorker`].
#[derive(Debug, Default)]
pub struct NotifyMetrics {
    pub events_processed: AtomicU64,
    pub inval_inode_calls: AtomicU64,
    pub inval_entry_calls: AtomicU64,
    pub subtree_overflows: AtomicU64,
    pub acks_sent: AtomicU64,
    pub acks_withheld: AtomicU64,
    pub last_acked_seq: AtomicU64,
    pub timeouts: AtomicU64,
    pub errors: AtomicU64,
}

/// Snapshot of [`NotifyMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyMetricsSnapshot {
    pub events_processed: u64,
    pub inval_inode_calls: u64,
    pub inval_entry_calls: u64,
    pub subtree_overflows: u64,
    pub acks_sent: u64,
    pub acks_withheld: u64,
    pub last_acked_seq: u64,
    pub timeouts: u64,
    pub errors: u64,
}

impl NotifyMetrics {
    #[must_use]
    pub fn snapshot(&self) -> NotifyMetricsSnapshot {
        NotifyMetricsSnapshot {
            events_processed: self.events_processed.load(Ordering::Acquire),
            inval_inode_calls: self.inval_inode_calls.load(Ordering::Acquire),
            inval_entry_calls: self.inval_entry_calls.load(Ordering::Acquire),
            subtree_overflows: self.subtree_overflows.load(Ordering::Acquire),
            acks_sent: self.acks_sent.load(Ordering::Acquire),
            acks_withheld: self.acks_withheld.load(Ordering::Acquire),
            last_acked_seq: self.last_acked_seq.load(Ordering::Acquire),
            timeouts: self.timeouts.load(Ordering::Acquire),
            errors: self.errors.load(Ordering::Acquire),
        }
    }
}

/// Handle to a running dedicated [`NotifyWorker`] task.
pub struct NotifyWorkerHandle {
    shutdown_tx: watch::Sender<bool>,
    metrics: Arc<NotifyMetrics>,
    join: tokio::task::JoinHandle<()>,
}

impl NotifyWorkerHandle {
    #[must_use]
    pub fn metrics(&self) -> Arc<NotifyMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Signals the worker to exit cleanly and awaits its termination.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join.await;
    }

    /// Awaits worker termination (e.g. after the sender side closes).
    pub async fn join(self) {
        let _ = self.join.await;
    }
}

/// Spawns the dedicated anti-deadlock notification worker task.
pub fn spawn_notify_worker(
    rx: NotifyReceiver,
    cache: Arc<InodeTable>,
    notifier: Arc<dyn FuseNotifier>,
    ack_sender: Arc<dyn BarrierAckSender>,
    config: NotifyWorkerConfig,
) -> NotifyWorkerHandle {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(NotifyMetrics::default());
    let worker = NotifyWorker {
        rx,
        cache,
        notifier,
        ack_sender,
        config,
        metrics: Arc::clone(&metrics),
        shutdown_rx,
    };
    let join = tokio::spawn(worker.run());
    NotifyWorkerHandle {
        shutdown_tx,
        metrics,
        join,
    }
}

struct NotifyWorker {
    rx: NotifyReceiver,
    cache: Arc<InodeTable>,
    notifier: Arc<dyn FuseNotifier>,
    ack_sender: Arc<dyn BarrierAckSender>,
    config: NotifyWorkerConfig,
    metrics: Arc<NotifyMetrics>,
    shutdown_rx: watch::Receiver<bool>,
}

impl NotifyWorker {
    async fn run(mut self) {
        loop {
            let next_event = tokio::select! {
                biased;
                res = self.shutdown_rx.changed() => {
                    if res.is_err() || *self.shutdown_rx.borrow() {
                        debug!("notify worker received shutdown signal");
                        break;
                    }
                    continue;
                }
                maybe_ev = self.rx.recv() => maybe_ev,
            };

            let Some(event) = next_event else {
                debug!("notify worker channel closed");
                break;
            };

            if self.handle_event(event).await {
                debug!("notify worker stopping after FUSE mount abort");
                break;
            }
        }
    }

    /// Processes a single notification event. Returns `true` if the FUSE mount was aborted.
    async fn handle_event(&self, event: InvalNotification) -> bool {
        trace!(
            seq = event.seq,
            kind = ?event.kind,
            path = %event.path,
            "processing server-push invalidation"
        );

        // Step 1: Acquire InodeTable mutex briefly to clear userspace caches and copy
        // out the invalidation plan. The mutex is dropped BEFORE returning `plan`.
        let plan: InvalPlan = match event.kind {
            InvalKind::Inode => self.cache.plan_inode_invalidation(&event.path),
            InvalKind::Entry => self.cache.plan_entry_invalidation(
                event.parent.as_deref(),
                event.name.as_deref(),
                &event.path,
            ),
            InvalKind::SubtreeOverflow => {
                self.metrics
                    .subtree_overflows
                    .fetch_add(1, Ordering::Relaxed);
                self.cache.plan_subtree_overflow_invalidation(&event.path)
            }
        };

        // Step 2: Issue kernel FUSE notifications with ZERO locks held and bounded timeout.
        // Track whether EVERY invalidation succeeded (only benign ENOENT is ignored).
        let mut all_invalidations_ok = true;

        for (parent_ino, child_name) in &plan.entry_invals {
            self.metrics
                .inval_entry_calls
                .fetch_add(1, Ordering::Relaxed);
            match tokio::time::timeout(
                self.config.per_notify_timeout,
                self.notifier.inval_entry(*parent_ino, child_name),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.is_benign_enoent() => {
                    trace!(
                        parent_ino,
                        child_name, "FUSE_NOTIFY_INVAL_ENTRY returned benign ENOENT"
                    );
                }
                Ok(Err(e)) if e.is_abort() => {
                    error!(parent_ino, child_name, error = %e, "FUSE_NOTIFY_INVAL_ENTRY mount aborted");
                    self.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    if event.seq > 0 {
                        self.metrics.acks_withheld.fetch_add(1, Ordering::Relaxed);
                    }
                    return true;
                }
                Ok(Err(NotifyError::Timeout)) => {
                    error!(
                        seq = event.seq,
                        parent_ino, child_name, "FUSE_NOTIFY_INVAL_ENTRY reported timeout"
                    );
                    self.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                    all_invalidations_ok = false;
                }
                Ok(Err(e)) => {
                    error!(
                        seq = event.seq,
                        parent_ino,
                        child_name,
                        error = %e,
                        "FUSE_NOTIFY_INVAL_ENTRY error"
                    );
                    self.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    all_invalidations_ok = false;
                }
                Err(_) => {
                    error!(
                        seq = event.seq,
                        parent_ino, child_name, "FUSE_NOTIFY_INVAL_ENTRY timed out"
                    );
                    self.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                    all_invalidations_ok = false;
                }
            }
        }

        for &ino in &plan.inode_invals {
            self.metrics
                .inval_inode_calls
                .fetch_add(1, Ordering::Relaxed);
            match tokio::time::timeout(
                self.config.per_notify_timeout,
                self.notifier.inval_inode(ino, 0, 0),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.is_benign_enoent() => {
                    trace!(ino, "FUSE_NOTIFY_INVAL_INODE returned benign ENOENT");
                }
                Ok(Err(e)) if e.is_abort() => {
                    error!(ino, error = %e, "FUSE_NOTIFY_INVAL_INODE mount aborted");
                    self.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    if event.seq > 0 {
                        self.metrics.acks_withheld.fetch_add(1, Ordering::Relaxed);
                    }
                    return true;
                }
                Ok(Err(NotifyError::Timeout)) => {
                    error!(
                        seq = event.seq,
                        ino, "FUSE_NOTIFY_INVAL_INODE reported timeout"
                    );
                    self.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                    all_invalidations_ok = false;
                }
                Ok(Err(e)) => {
                    error!(seq = event.seq, ino, error = %e, "FUSE_NOTIFY_INVAL_INODE error");
                    self.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    all_invalidations_ok = false;
                }
                Err(_) => {
                    error!(seq = event.seq, ino, "FUSE_NOTIFY_INVAL_INODE timed out");
                    self.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                    all_invalidations_ok = false;
                }
            }
        }

        self.metrics
            .events_processed
            .fetch_add(1, Ordering::Relaxed);

        // Step 3: Acknowledge barrier STRICTLY ONLY when ALL kernel invalidations succeeded.
        // If any invalidation failed or timed out, withhold the ACK so the host SSH barrier
        // fails/times out loudly instead of returning stale reads.
        if event.seq > 0 {
            if !all_invalidations_ok {
                error!(
                    seq = event.seq,
                    path = %event.path,
                    "withholding barrier-ack@openssh.ext after kernel invalidation failure or timeout"
                );
                self.metrics.acks_withheld.fetch_add(1, Ordering::Relaxed);
            } else {
                match tokio::time::timeout(
                    self.config.barrier_ack_timeout,
                    self.ack_sender.send_barrier_ack(event.seq),
                )
                .await
                {
                    Ok(Ok(())) => {
                        self.metrics.acks_sent.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .last_acked_seq
                            .fetch_max(event.seq, Ordering::Release);
                    }
                    Ok(Err(e)) => {
                        warn!(seq = event.seq, error = %e, "failed to send barrier-ack@openssh.ext");
                        self.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        warn!(seq = event.seq, "barrier-ack@openssh.ext timed out");
                        self.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        false
    }
}
