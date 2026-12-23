//! Unit and concurrency stress tests for [`InodeTable`], [`InFlightWriteBarrier`],
//! and the dedicated anti-deadlock [`NotifyWorker`].

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use berth_sshfs::cache::{CacheConfig, InFlightWriteBarrier, InodeTable};
use berth_sshfs::fuse_wire::FUSE_ROOT_ID;
use berth_sshfs::notify_worker::{
    FuseNotifier, NotifyError, NotifyWorkerConfig, spawn_notify_worker,
};
use berth_sshfs::sftp_client::{BarrierAckSender, NotifyReceiver, SftpClient, SftpClientConfig};
use berth_sshfs::sftp_wire::{InvalKind, InvalNotification, SftpAttrs, SftpError};

use common::{MockServerOptions, MockServerState, spawn_mock_sftp_server};

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedEvent {
    InvalEntry { parent: u64, name: String },
    InvalInode { ino: u64, off: i64, len: i64 },
    BarrierAck { seq: u64 },
}

/// Mock notifier that records every kernel invalidation call, optionally delays,
/// and optionally re-enters `InodeTable` while executing to prove zero lock holding!
struct RecordingNotifier {
    events: Arc<Mutex<Vec<(RecordedEvent, Instant)>>>,
    reenter_cache: Option<Arc<InodeTable>>,
    delay: Duration,
}

impl FuseNotifier for RecordingNotifier {
    fn inval_inode(
        &self,
        ino: u64,
        off: i64,
        len: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
        Box::pin(async move {
            if let Some(ref cache) = self.reenter_cache {
                // Re-acquiring the InodeTable mutex INSIDE kernel invalidation will
                // immediately deadlock if NotifyWorker held the lock across this call!
                let _ = cache.rel_path(ino);
                let _ = cache.get_cached_attr(ino);
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.events
                .lock()
                .unwrap()
                .push((RecordedEvent::InvalInode { ino, off, len }, Instant::now()));
            Ok(())
        })
    }

    fn inval_entry(
        &self,
        parent: u64,
        name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
        let name = name.to_owned();
        Box::pin(async move {
            if let Some(ref cache) = self.reenter_cache {
                let _ = cache.rel_path(parent);
                let _ = cache.get_cached_dir(parent);
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.events
                .lock()
                .unwrap()
                .push((RecordedEvent::InvalEntry { parent, name }, Instant::now()));
            Ok(())
        })
    }

    fn notify_delete(
        &self,
        _parent: u64,
        _child: u64,
        _name: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

struct RecordingAckSender {
    events: Arc<Mutex<Vec<(RecordedEvent, Instant)>>>,
}

impl BarrierAckSender for RecordingAckSender {
    fn send_barrier_ack(
        &self,
        seq: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), SftpError>> + Send + '_>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push((RecordedEvent::BarrierAck { seq }, Instant::now()));
            Ok(())
        })
    }
}

fn file_attrs(size: u64) -> SftpAttrs {
    SftpAttrs {
        size: Some(size),
        permissions: Some(libc::S_IFREG | 0o644),
        mtime: Some(1_700_000_000),
        ..SftpAttrs::default()
    }
}

fn dir_attrs() -> SftpAttrs {
    SftpAttrs {
        size: Some(4096),
        permissions: Some(libc::S_IFDIR | 0o755),
        mtime: Some(1_700_000_000),
        ..SftpAttrs::default()
    }
}

#[test]
fn inode_table_hardlinks_nlookup_forget_and_dir_rename() {
    let table = InodeTable::new("/workspace", CacheConfig::default());

    let dir = table
        .lookup_or_insert(FUSE_ROOT_ID, "src", &dir_attrs(), true)
        .unwrap();
    let f1 = table
        .lookup_or_insert(dir.ino, "a.rs", &file_attrs(10), true)
        .unwrap();
    assert_eq!(table.nlookup_of(f1.ino), 1);

    // Hardlink shares the exact same inode number across two paths.
    let link = table
        .record_hardlink(f1.ino, dir.ino, "a-link.rs", &file_attrs(10))
        .unwrap();
    assert_eq!(link.ino, f1.ino);
    assert_eq!(table.nlookup_of(f1.ino), 2);
    assert_eq!(table.ino_of_path("/src/a-link.rs"), Some(f1.ino));

    // Unlink first name: inode stays live under second hardlink.
    table.record_unlink(dir.ino, "a.rs");
    assert_eq!(table.ino_of_path("/src/a.rs"), None);
    assert_eq!(table.ino_of_path("/src/a-link.rs"), Some(f1.ino));
    assert_eq!(table.rel_path(f1.ino).as_deref(), Some("/src/a-link.rs"));

    // Rename parent directory: descendant canonical path is rewritten cleanly.
    table
        .record_rename(FUSE_ROOT_ID, "src", FUSE_ROOT_ID, "pkg")
        .unwrap();
    assert_eq!(table.ino_of_path("/pkg"), Some(dir.ino));
    assert_eq!(table.ino_of_path("/pkg/a-link.rs"), Some(f1.ino));
    assert_eq!(table.rel_path(f1.ino).as_deref(), Some("/pkg/a-link.rs"));

    // Unlink remaining link while nlookup > 0: open inode remains until FORGET drops nlookup to 0.
    table.record_unlink(dir.ino, "a-link.rs");
    assert_eq!(table.nlookup_of(f1.ino), 2);
    table.forget(f1.ino, 1);
    assert_eq!(table.nlookup_of(f1.ino), 1);
    table.forget(f1.ino, 1);
    assert_eq!(table.nlookup_of(f1.ino), 0);

    // Root inode must never be evicted on FORGET.
    table.forget(FUSE_ROOT_ID, 999);
    assert_eq!(table.rel_path(FUSE_ROOT_ID).as_deref(), Some("/"));
}

#[tokio::test]
async fn in_flight_write_barrier_drains_after_commits() {
    let barrier = InFlightWriteBarrier::new();
    let mut g1 = barrier.begin_write();
    let mut g2 = barrier.begin_write();
    assert_eq!(barrier.in_flight_count(), 2);

    let drained = Arc::new(AtomicBool::new(false));
    let drain_task = tokio::spawn({
        let barrier = Arc::clone(&barrier);
        let drained = Arc::clone(&drained);
        async move {
            barrier.wait_drained().await;
            drained.store(true, Ordering::Release);
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!drained.load(Ordering::Acquire));

    g1.mark_committed();
    drop(g1);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!drained.load(Ordering::Acquire));

    g2.mark_committed();
    drop(g2);
    drain_task.await.unwrap();
    assert!(drained.load(Ordering::Acquire));
    assert_eq!(barrier.in_flight_count(), 0);
    assert_eq!(barrier.total_committed(), 2);
}

#[tokio::test]
async fn server_push_notify_inval_end_to_end_strict_barrier_ack_ordering() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let mut init = MockServerState::with_root();
    init.put_dir("/src");
    init.put_dir("/src/sub");
    init.put_dir("/other");
    init.put_file("/src/a.rs", b"v1");
    init.put_file("/src/sub/b.rs", b"v1");
    init.put_file("/other/keep.txt", b"keep");

    let server = spawn_mock_sftp_server(server_io, init, MockServerOptions::default());
    let (client, notify_rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();

    // Populate InodeTable cache with long TTL so invalidation effect is observable.
    let cache = Arc::new(InodeTable::new(
        "/",
        CacheConfig {
            attr_ttl: Duration::from_secs(60),
            entry_ttl: Duration::from_secs(60),
            dir_ttl: Duration::from_secs(60),
            ..CacheConfig::default()
        },
    ));
    let src = cache
        .lookup_or_insert(FUSE_ROOT_ID, "src", &dir_attrs(), true)
        .unwrap();
    let sub = cache
        .lookup_or_insert(src.ino, "sub", &dir_attrs(), true)
        .unwrap();
    let a = cache
        .lookup_or_insert(src.ino, "a.rs", &file_attrs(2), true)
        .unwrap();
    let b = cache
        .lookup_or_insert(sub.ino, "b.rs", &file_attrs(2), true)
        .unwrap();
    let other = cache
        .lookup_or_insert(FUSE_ROOT_ID, "other", &dir_attrs(), true)
        .unwrap();
    let keep = cache
        .lookup_or_insert(other.ino, "keep.txt", &file_attrs(4), true)
        .unwrap();

    let events = Arc::new(Mutex::new(Vec::new()));
    let notifier = Arc::new(RecordingNotifier {
        events: Arc::clone(&events),
        reenter_cache: Some(Arc::clone(&cache)),
        delay: Duration::from_millis(15),
    });
    let ack_sender = Arc::new(client.clone());

    let worker = spawn_notify_worker(
        notify_rx,
        Arc::clone(&cache),
        notifier,
        ack_sender,
        NotifyWorkerConfig::default(),
    );

    // Push 1: Inode invalidation for /src/a.rs (seq = 10).
    server.push_notify_inval(&InvalNotification {
        seq: 10,
        kind: InvalKind::Inode,
        path: "/src/a.rs".to_owned(),
        parent: None,
        name: None,
    });

    // Push 2: Entry invalidation using exact `SSH_FXP_EXTENDED(id=0, "notify-inval@openssh.ext", ssh_string(json))`
    // wire encoding emitted by `src/workstation/sftp_server.rs` (seq = 11).
    server.push_notify_inval_extended_frame(&InvalNotification {
        seq: 11,
        kind: InvalKind::Entry,
        path: "/src/sub/b.rs".to_owned(),
        parent: Some("/src/sub".to_owned()),
        name: Some("b.rs".to_owned()),
    });

    // Wait until seq 11 ack arrives at the mock SFTP server.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if server.state.lock().unwrap().barrier_acks.contains(&11) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for barrier_ack seq 11");

    // Verify local caches for a.rs and b.rs were invalidated while unrelated keep.txt stayed cached.
    assert!(cache.get_cached_attr(a.ino).is_none());
    assert!(cache.get_cached_attr(b.ino).is_none());
    assert!(cache.get_cached_attr(keep.ino).is_some());

    // Re-warm /src subtree, then push SubtreeOverflow (seq = 12).
    cache.update_attr(a.ino, &file_attrs(5));
    cache.update_attr(b.ino, &file_attrs(5));
    assert!(cache.get_cached_attr(a.ino).is_some());
    assert!(cache.get_cached_attr(b.ino).is_some());

    server.push_notify_inval_extended_frame(&InvalNotification {
        seq: 12,
        kind: InvalKind::SubtreeOverflow,
        path: "/src".to_owned(),
        parent: Some(String::new()),
        name: Some(String::new()),
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if server.state.lock().unwrap().barrier_acks.contains(&12) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for barrier_ack seq 12");

    // SubtreeOverflow invalidated all /src descendants while leaving /other/keep.txt cached.
    assert!(cache.get_cached_attr(src.ino).is_none());
    assert!(cache.get_cached_attr(sub.ino).is_none());
    assert!(cache.get_cached_attr(a.ino).is_none());
    assert!(cache.get_cached_attr(b.ino).is_none());
    assert!(cache.get_cached_attr(keep.ino).is_some());

    // Verify strict happens-before: every invalidation for seq 10/11/12 completed BEFORE its ack!
    let acks = server.state.lock().unwrap().ack_event_log.clone();
    assert_eq!(
        acks.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        vec![10, 11, 12]
    );

    let recorded = events.lock().unwrap().clone();
    let t_ack_10 = acks[0].1;
    let t_inval_a = recorded
        .iter()
        .find(|(ev, _)| {
            *ev == RecordedEvent::InvalInode {
                ino: a.ino,
                off: 0,
                len: 0,
            }
        })
        .expect("missing InvalInode for a.rs")
        .1;
    assert!(
        t_inval_a <= t_ack_10,
        "FUSE_NOTIFY_INVAL_INODE must complete strictly before barrier-ack(10)"
    );

    let t_ack_11 = acks[1].1;
    let t_inval_entry_b = recorded
        .iter()
        .find(|(ev, _)| {
            *ev == RecordedEvent::InvalEntry {
                parent: sub.ino,
                name: "b.rs".to_owned(),
            }
        })
        .expect("missing InvalEntry for b.rs")
        .1;
    assert!(
        t_inval_entry_b <= t_ack_11,
        "FUSE_NOTIFY_INVAL_ENTRY must complete strictly before barrier-ack(11)"
    );

    let metrics = worker.metrics().snapshot();
    assert_eq!(metrics.events_processed, 3);
    assert_eq!(metrics.subtree_overflows, 1);
    assert_eq!(metrics.acks_sent, 3);
    assert_eq!(metrics.last_acked_seq, 12);

    worker.shutdown().await;
}

#[tokio::test]
async fn anti_deadlock_stress_concurrent_lookups_and_burst_invalidations() {
    let cache = Arc::new(InodeTable::new("/", CacheConfig::default()));
    let dir = cache
        .lookup_or_insert(FUSE_ROOT_ID, "hot", &dir_attrs(), true)
        .unwrap();
    let mut file_inos = Vec::new();
    for i in 0..16 {
        let f = cache
            .lookup_or_insert(dir.ino, &format!("f{i}.txt"), &file_attrs(i as u64), true)
            .unwrap();
        file_inos.push(f.ino);
    }

    // Small bounded channel (capacity 8) to exercise overflow coalescing under burst load!
    let (tx, rx) = NotifyReceiver::channel(8);
    let events = Arc::new(Mutex::new(Vec::new()));
    let notifier = Arc::new(RecordingNotifier {
        events: Arc::clone(&events),
        reenter_cache: Some(Arc::clone(&cache)),
        delay: Duration::from_millis(1),
    });
    let ack_sender = Arc::new(RecordingAckSender {
        events: Arc::clone(&events),
    });

    let worker = spawn_notify_worker(
        rx,
        Arc::clone(&cache),
        notifier,
        ack_sender,
        NotifyWorkerConfig::default(),
    );

    // Spawn 12 concurrent tasks hammering FUSE lookup/getattr paths while invalidations fly.
    let stop = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicUsize::new(0));
    let mut readers = Vec::new();
    for t in 0..12 {
        let cache = Arc::clone(&cache);
        let stop = Arc::clone(&stop);
        let ops = Arc::clone(&ops);
        let inos = file_inos.clone();
        readers.push(tokio::spawn(async move {
            let mut n = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let idx = (t + n) % inos.len();
                let _ = cache.get_cached_attr(inos[idx]);
                let _ = cache.lookup_or_insert(
                    dir.ino,
                    &format!("f{idx}.txt"),
                    &file_attrs((n % 100) as u64),
                    false,
                );
                ops.fetch_add(1, Ordering::Relaxed);
                n += 1;
                if n.is_multiple_of(8) {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }

    // Burst 80 rapid invalidations (10x the bounded mpsc capacity!).
    for seq in 1..=80u64 {
        let idx = (seq as usize) % file_inos.len();
        tx.push_nonblocking(InvalNotification {
            seq,
            kind: if seq % 10 == 0 {
                InvalKind::SubtreeOverflow
            } else if seq % 2 == 0 {
                InvalKind::Entry
            } else {
                InvalKind::Inode
            },
            path: if seq % 10 == 0 {
                "/hot".to_owned()
            } else {
                format!("/hot/f{idx}.txt")
            },
            parent: Some("/hot".to_owned()),
            name: Some(format!("f{idx}.txt")),
        });
    }
    tx.close();
    drop(tx);

    // Worker must process everything and reach seq == 80 without any deadlock.
    let metrics = worker.metrics();
    tokio::time::timeout(Duration::from_secs(10), worker.join())
        .await
        .expect("NotifyWorker deadlocked under concurrent lookup + burst invalidation load");

    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.await.unwrap();
    }

    let snap = metrics.snapshot();
    assert_eq!(snap.last_acked_seq, 80);
    assert!(ops.load(Ordering::Relaxed) > 0);

    // Verify no BarrierAck ever appeared before its own invalidation in the event log:
    // specifically the last event in the log must be BarrierAck { seq: 80 }.
    let log = events.lock().unwrap();
    assert_eq!(
        log.last().map(|(e, _)| e),
        Some(&RecordedEvent::BarrierAck { seq: 80 })
    );
}

#[tokio::test]
async fn notify_worker_enforces_per_notification_timeout_and_exits_on_abort() {
    struct HangingOrAbortNotifier {
        mode_abort: bool,
    }

    impl FuseNotifier for HangingOrAbortNotifier {
        fn inval_inode(
            &self,
            _ino: u64,
            _off: i64,
            _len: i64,
        ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
            let abort = self.mode_abort;
            Box::pin(async move {
                if abort {
                    Err(NotifyError::Aborted(libc::ENODEV))
                } else {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok(())
                }
            })
        }

        fn inval_entry(
            &self,
            _parent: u64,
            _name: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }

        fn notify_delete(
            &self,
            _parent: u64,
            _child: u64,
            _name: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
    }

    // 1. Per-notification timeout prevents a wedged mount from hanging NotifyWorker forever,
    //    AND MUST strictly withhold barrier-ack@openssh.ext so the host barrier fails loudly.
    let cache = Arc::new(InodeTable::new("/", CacheConfig::default()));
    let _f = cache
        .lookup_or_insert(FUSE_ROOT_ID, "wedged.txt", &file_attrs(1), true)
        .unwrap();
    let (tx, rx) = NotifyReceiver::channel(8);
    let ack_events = Arc::new(Mutex::new(Vec::new()));
    let worker = spawn_notify_worker(
        rx,
        Arc::clone(&cache),
        Arc::new(HangingOrAbortNotifier { mode_abort: false }),
        Arc::new(RecordingAckSender {
            events: Arc::clone(&ack_events),
        }),
        NotifyWorkerConfig {
            per_notify_timeout: Duration::from_millis(30),
            barrier_ack_timeout: Duration::from_secs(1),
        },
    );
    let metrics = worker.metrics();
    tx.push_nonblocking(InvalNotification {
        seq: 5,
        kind: InvalKind::Inode,
        path: "/wedged.txt".to_owned(),
        parent: None,
        name: None,
    });
    tx.close();
    drop(tx);
    tokio::time::timeout(Duration::from_secs(2), worker.join())
        .await
        .expect("worker hung past per_notify_timeout");
    let snap = metrics.snapshot();
    assert_eq!(snap.timeouts, 1);
    assert_eq!(snap.acks_sent, 0);
    assert_eq!(snap.acks_withheld, 1);
    assert_eq!(snap.last_acked_seq, 0);
    assert!(ack_events.lock().unwrap().is_empty());

    // 2. ENODEV abort causes NotifyWorker to exit cleanly without sending stale ack.
    let (tx2, rx2) = NotifyReceiver::channel(8);
    let ack_events2 = Arc::new(Mutex::new(Vec::new()));
    let worker2 = spawn_notify_worker(
        rx2,
        cache,
        Arc::new(HangingOrAbortNotifier { mode_abort: true }),
        Arc::new(RecordingAckSender {
            events: Arc::clone(&ack_events2),
        }),
        NotifyWorkerConfig::default(),
    );
    let metrics2 = worker2.metrics();
    tx2.push_nonblocking(InvalNotification {
        seq: 6,
        kind: InvalKind::Inode,
        path: "/wedged.txt".to_owned(),
        parent: None,
        name: None,
    });
    tokio::time::timeout(Duration::from_secs(2), worker2.join())
        .await
        .expect("worker did not exit on ENODEV abort");
    let snap2 = metrics2.snapshot();
    assert_eq!(snap2.acks_sent, 0);
    assert_eq!(snap2.acks_withheld, 1);
    assert!(ack_events2.lock().unwrap().is_empty());
}

#[tokio::test]
async fn notify_worker_withholds_barrier_ack_on_io_error_and_timeout_allows_benign_enoent() {
    #[derive(Clone, Copy)]
    enum Outcome {
        Ok,
        BenignEnoent,
        IoError(i32),
        ReportedTimeout,
        Hang,
    }

    struct ScriptedNotifier {
        entry_outcome: Mutex<Outcome>,
        inode_outcome: Mutex<Outcome>,
    }

    impl ScriptedNotifier {
        fn eval(outcome: Outcome) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send>> {
            Box::pin(async move {
                match outcome {
                    Outcome::Ok => Ok(()),
                    Outcome::BenignEnoent => Err(NotifyError::Io(
                        std::io::Error::from_raw_os_error(libc::ENOENT),
                    )),
                    Outcome::IoError(errno) => {
                        Err(NotifyError::Io(std::io::Error::from_raw_os_error(errno)))
                    }
                    Outcome::ReportedTimeout => Err(NotifyError::Timeout),
                    Outcome::Hang => {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(())
                    }
                }
            })
        }
    }

    impl FuseNotifier for ScriptedNotifier {
        fn inval_inode(
            &self,
            _ino: u64,
            _off: i64,
            _len: i64,
        ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
            let o = *self.inode_outcome.lock().unwrap();
            Self::eval(o)
        }

        fn inval_entry(
            &self,
            _parent: u64,
            _name: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
            let o = *self.entry_outcome.lock().unwrap();
            Self::eval(o)
        }

        fn notify_delete(
            &self,
            _parent: u64,
            _child: u64,
            _name: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), NotifyError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
    }

    let run_case = |entry_outcome: Outcome, inode_outcome: Outcome, seq: u64| async move {
        let cache = Arc::new(InodeTable::new("/", CacheConfig::default()));
        let _f = cache
            .lookup_or_insert(FUSE_ROOT_ID, "target.txt", &file_attrs(12), true)
            .unwrap();
        let (tx, rx) = NotifyReceiver::channel(8);
        let ack_events = Arc::new(Mutex::new(Vec::new()));
        let notifier = Arc::new(ScriptedNotifier {
            entry_outcome: Mutex::new(entry_outcome),
            inode_outcome: Mutex::new(inode_outcome),
        });
        let worker = spawn_notify_worker(
            rx,
            cache,
            notifier,
            Arc::new(RecordingAckSender {
                events: Arc::clone(&ack_events),
            }),
            NotifyWorkerConfig {
                per_notify_timeout: Duration::from_millis(25),
                barrier_ack_timeout: Duration::from_secs(1),
            },
        );
        let metrics = worker.metrics();
        tx.push_nonblocking(InvalNotification {
            seq,
            kind: InvalKind::Entry,
            path: "/target.txt".to_owned(),
            parent: Some("/".to_owned()),
            name: Some("target.txt".to_owned()),
        });
        tx.close();
        drop(tx);
        tokio::time::timeout(Duration::from_secs(2), worker.join())
            .await
            .expect("worker timed out");
        (metrics.snapshot(), ack_events.lock().unwrap().clone())
    };

    // 1. Entry I/O error (EIO) withholds barrier-ack.
    let (snap, acks) = run_case(Outcome::IoError(libc::EIO), Outcome::Ok, 101).await;
    assert_eq!(snap.errors, 1);
    assert_eq!(snap.acks_sent, 0);
    assert_eq!(snap.acks_withheld, 1);
    assert_eq!(snap.last_acked_seq, 0);
    assert!(acks.is_empty());

    // 2. Partial failure: entry succeeds, inode returns EINVAL -> MUST withhold barrier-ack.
    let (snap, acks) = run_case(Outcome::Ok, Outcome::IoError(libc::EINVAL), 102).await;
    assert_eq!(snap.errors, 1);
    assert_eq!(snap.acks_sent, 0);
    assert_eq!(snap.acks_withheld, 1);
    assert_eq!(snap.last_acked_seq, 0);
    assert!(acks.is_empty());

    // 3. Reported NotifyError::Timeout on entry -> MUST withhold barrier-ack.
    let (snap, acks) = run_case(Outcome::ReportedTimeout, Outcome::Ok, 103).await;
    assert_eq!(snap.timeouts, 1);
    assert_eq!(snap.acks_sent, 0);
    assert_eq!(snap.acks_withheld, 1);
    assert!(acks.is_empty());

    // 4. Wall-clock timeout on inode -> MUST withhold barrier-ack.
    let (snap, acks) = run_case(Outcome::Ok, Outcome::Hang, 104).await;
    assert_eq!(snap.timeouts, 1);
    assert_eq!(snap.acks_sent, 0);
    assert_eq!(snap.acks_withheld, 1);
    assert!(acks.is_empty());

    // 5. Benign ENOENT on entry & inode (already evicted in kernel) -> MUST succeed and send ACK.
    let (snap, acks) = run_case(Outcome::BenignEnoent, Outcome::BenignEnoent, 105).await;
    assert_eq!(snap.errors, 0);
    assert_eq!(snap.timeouts, 0);
    assert_eq!(snap.acks_sent, 1);
    assert_eq!(snap.acks_withheld, 0);
    assert_eq!(snap.last_acked_seq, 105);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].0, RecordedEvent::BarrierAck { seq: 105 });
}
