#![deny(unsafe_code)]
//! `berth-guestd` — Linux Micro-VM `/sbin/init` and per-session isolation supervisor.
//!
//! # Architecture
//! - [`init`]: early Linux boot mount table (`proc`, `sysfs`, `devtmpfs`,
//!   `tmpfs`, `zram`, RO `/opt/tools`, RW `/home/dev`, root-owned `0755`
//!   `/run/sys-state`) behind the testable [`init::GuestOsOps`] trait.
//! - [`session`]: per-session `CLONE_NEWNS` + `CLONE_NEWNET` isolation,
//!   private `tun0` <-> `ChannelKind::NetFrame` bridge, POSIX PTY spawn +
//!   `SIGWINCH` resize + signal/cancel forwarding, private `/tmp/inbox`
//!   (`0400`), and fail-closed `WorkflowAssetSync` read-only projection.
//! - [`status`]: zero-env atomic status publisher (`/run/sys-state/quota.json`,
//!   `0444`) enforcing per-lease sequence monotonicity and disconnect/expiry
//!   stale marking.
//! - [`fuse_watchdog`]: tracks FUSE connection IDs per `(session_id, mount_id)`
//!   and aborts `<fusectl_root>/<conn_id>/abort` (`"1"`) on revoke or host
//!   disconnect to prevent `D-state` kernel hangs.
//! - [`session_sync`]: one-way authoritative `home.img` replication via
//!   [`session_sync::JsonlReplicator`] and [`session_sync::SqliteBackupReplicator`]
//!   (`rusqlite::backup::Backup`).

pub mod fuse_watchdog;
pub mod init;
pub mod session;
pub mod session_sync;
pub mod status;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use berth_protocol::{
    ChannelKind, ControlEnvelope, ControlMessage, MuxStream, MuxStreamWriter, PROTOCOL_VERSION,
    StreamMux,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::fuse_watchdog::{DisconnectAbortReport, FuseWatchdog};
use crate::init::{
    FUSE_CONNECTIONS_ROOT, GUEST_HOME_DIR, GUEST_SESSIONS_STAGE_DIR, GuestOsOps,
    PROC_MOUNTINFO_PATH,
};
use crate::session::{
    LinuxSshfsMountRunner, MockMountRunner, MountGrantSpec, MountRunner, NamespaceMode,
    SessionExitEvent, SessionManager, StartSessionSpec, StreamBind,
};
pub use crate::session_sync::{
    PendingSyncBatch, PhantomPollBatch, PhantomSeedBaseline, PhantomSessionReplicator,
    SessionSyncCoordinator, SyncSourceConfig, SyncSourceKind, discover_default_sync_sources,
};
use crate::status::{StatusRegistry, StatusSnapshotInput, now_unix_secs};

/// Runtime configuration for [`GuestDaemon`].
#[derive(Debug, Clone)]
pub struct GuestDaemonConfig {
    pub vm_epoch: u64,
    pub guest_version: String,
    pub sessions_base_dir: PathBuf,
    pub home_dir: PathBuf,
    pub fusectl_root: PathBuf,
    pub mountinfo_path: PathBuf,
    pub namespace_mode: NamespaceMode,
    pub dev_uid: u32,
    pub dev_gid: u32,
    pub sync_sources: Vec<SyncSourceConfig>,
    pub auto_discover_sync_sources: bool,
    pub default_account_key: String,
}

impl Default for GuestDaemonConfig {
    fn default() -> Self {
        Self {
            vm_epoch: 1,
            guest_version: env!("CARGO_PKG_VERSION").to_string(),
            sessions_base_dir: PathBuf::from(GUEST_SESSIONS_STAGE_DIR),
            home_dir: PathBuf::from(GUEST_HOME_DIR),
            fusectl_root: PathBuf::from(FUSE_CONNECTIONS_ROOT),
            mountinfo_path: PathBuf::from(PROC_MOUNTINFO_PATH),
            namespace_mode: NamespaceMode::LinuxKernel,
            dev_uid: 1000,
            dev_gid: 1000,
            sync_sources: Vec::new(),
            auto_discover_sync_sources: true,
            default_account_key: "default".to_string(),
        }
    }
}

/// Summary returned when [`GuestDaemon::serve_mux`] or [`GuestDaemon::serve_transport`] exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    pub graceful: bool,
    pub sessions_drained: usize,
    pub final_sync_chunks_sent: usize,
    pub fstrim_invoked: bool,
    pub fstrim_trimmed_bytes: u64,
    pub disconnect_fuse_aborts: Vec<DisconnectAbortReport>,
    pub disconnect_stale_sessions: usize,
}

/// Errors returned by [`GuestDaemon`].
#[derive(Debug, Error)]
pub enum GuestDaemonError {
    #[error("daemon I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(#[from] berth_protocol::ProtocolError),
}

struct ShutdownTrigger {
    grace_ms: u64,
    fstrim: bool,
}

/// Top-level `berth-guestd` supervisor running over [`StreamMux`].
pub struct GuestDaemon {
    config: GuestDaemonConfig,
    os_ops: Arc<dyn GuestOsOps>,
    status_registry: Arc<StatusRegistry>,
    fuse_watchdog: Arc<FuseWatchdog>,
    session_manager: Arc<SessionManager>,
    exit_rx: Mutex<Option<mpsc::Receiver<SessionExitEvent>>>,
    sync_coordinator: Mutex<SessionSyncCoordinator>,
    active_account_key: Mutex<String>,
    next_event_id: AtomicU64,
    control_writer: Mutex<Option<Arc<MuxStreamWriter>>>,
    pre_drained_sessions: AtomicUsize,
    tracked_stream_tasks: AtomicUsize,
    shutdown_requested: AtomicBool,
    shutdown_params: Mutex<Option<ShutdownTrigger>>,
    shutdown_notify: Notify,
}

impl GuestDaemon {
    /// Creates a new [`GuestDaemon`] wired to `os_ops` with the default
    /// [`MountRunner`] for `config.namespace_mode`.
    #[must_use]
    pub fn new(config: GuestDaemonConfig, os_ops: Arc<dyn GuestOsOps>) -> Arc<Self> {
        Self::new_with_shared_phantom_state(
            config,
            os_ops,
            Arc::new(crate::session::SharedPhantomState::new()),
        )
    }

    /// Creates a new [`GuestDaemon`] sharing daemon-lifetime phantom recovery
    /// state (both in-flight barriers and unpreserved volatile tmpfs inventory)
    /// across sequential host vsock/UDS connections.
    #[must_use]
    pub fn new_with_shared_phantom_state(
        config: GuestDaemonConfig,
        os_ops: Arc<dyn GuestOsOps>,
        shared_phantoms: Arc<crate::session::SharedPhantomState>,
    ) -> Arc<Self> {
        let mount_runner: Arc<dyn MountRunner> = match config.namespace_mode {
            NamespaceMode::LinuxKernel => Arc::new(LinuxSshfsMountRunner::new(Arc::clone(&os_ops))),
            NamespaceMode::Simulated => {
                Arc::new(MockMountRunner::new(config.mountinfo_path.clone()))
            }
        };
        Self::with_mount_runner_and_shared_phantoms(config, os_ops, mount_runner, shared_phantoms)
    }

    /// Creates a new [`GuestDaemon`] with an explicitly injected [`MountRunner`]
    /// (e.g. [`MockMountRunner`] in integration tests).
    #[must_use]
    pub fn with_mount_runner(
        config: GuestDaemonConfig,
        os_ops: Arc<dyn GuestOsOps>,
        mount_runner: Arc<dyn MountRunner>,
    ) -> Arc<Self> {
        Self::with_mount_runner_and_shared_phantoms(
            config,
            os_ops,
            mount_runner,
            Arc::new(crate::session::SharedPhantomState::new()),
        )
    }

    #[must_use]
    fn with_mount_runner_and_shared_phantoms(
        config: GuestDaemonConfig,
        os_ops: Arc<dyn GuestOsOps>,
        mount_runner: Arc<dyn MountRunner>,
        shared_phantoms: Arc<crate::session::SharedPhantomState>,
    ) -> Arc<Self> {
        let status_registry = Arc::new(StatusRegistry::new());
        let fuse_watchdog = Arc::new(FuseWatchdog::new(
            config.fusectl_root.clone(),
            config.mountinfo_path.clone(),
            Arc::clone(&os_ops),
        ));
        let (exit_tx, exit_rx) = mpsc::channel(64);
        let session_manager = Arc::new(
            SessionManager::with_mount_runner(
                config.sessions_base_dir.clone(),
                config.namespace_mode,
                config.dev_uid,
                config.dev_gid,
                Arc::clone(&os_ops),
                Arc::clone(&status_registry),
                Arc::clone(&fuse_watchdog),
                mount_runner,
                exit_tx,
            )
            .with_home_dir(config.home_dir.clone())
            .with_shared_phantom_state(shared_phantoms),
        );

        let staging_root = config.sessions_base_dir.join(".sync-staging");
        let mut sync_coordinator = SessionSyncCoordinator::new(staging_root);
        for src in &config.sync_sources {
            sync_coordinator.register_source(src.clone(), false);
        }
        if config.auto_discover_sync_sources {
            let discovered = sync_coordinator
                .refresh_discovered_sources(&config.home_dir, &config.default_account_key);
            if discovered > 0 {
                debug!(
                    discovered,
                    home_dir = %config.home_dir.display(),
                    "auto-discovered guest agent session sync sources"
                );
            }
        }
        let active_account_key = config.default_account_key.clone();

        Arc::new(Self {
            config,
            os_ops,
            status_registry,
            fuse_watchdog,
            session_manager,
            exit_rx: Mutex::new(Some(exit_rx)),
            sync_coordinator: Mutex::new(sync_coordinator),
            active_account_key: Mutex::new(active_account_key),
            next_event_id: AtomicU64::new(1_000_000),
            control_writer: Mutex::new(None),
            pre_drained_sessions: AtomicUsize::new(0),
            tracked_stream_tasks: AtomicUsize::new(0),
            shutdown_requested: AtomicBool::new(false),
            shutdown_params: Mutex::new(None),
            shutdown_notify: Notify::new(),
        })
    }

    #[must_use]
    pub fn session_manager(&self) -> &Arc<SessionManager> {
        &self.session_manager
    }

    #[must_use]
    pub fn mount_runner(&self) -> &Arc<dyn MountRunner> {
        self.session_manager.mount_runner()
    }

    #[must_use]
    pub fn status_registry(&self) -> &Arc<StatusRegistry> {
        &self.status_registry
    }

    #[must_use]
    pub fn fuse_watchdog(&self) -> &Arc<FuseWatchdog> {
        &self.fuse_watchdog
    }

    /// Returns the live count of tracked stream handler tasks inside [`Self::serve_mux`].
    #[must_use]
    pub fn tracked_stream_task_count(&self) -> usize {
        self.tracked_stream_tasks.load(Ordering::SeqCst)
    }

    /// Runs the server event loop over any `AsyncRead + AsyncWrite` byte stream
    /// (vsock, Unix socket, or `tokio::io::DuplexStream`).
    pub async fn serve_transport<T>(
        self: &Arc<Self>,
        io: T,
    ) -> Result<ShutdownReport, GuestDaemonError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mux = Arc::new(StreamMux::new_server(io));
        self.serve_mux(mux).await
    }

    /// Runs the server event loop over an existing server-role [`StreamMux`].
    pub async fn serve_mux(
        self: &Arc<Self>,
        mux: Arc<StreamMux>,
    ) -> Result<ShutdownReport, GuestDaemonError> {
        self.session_manager.attach_mux(&mux);

        // Forward background `SessionExitEvent`s as `ControlMessage::SessionExited`.
        let exit_forwarder = self.spawn_exit_forwarder();

        // Periodically check status snapshot expiry while connected.
        let expiry_task = {
            let reg = Arc::clone(&self.status_registry);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    let _ = reg.sweep_expired(now_unix_secs());
                }
            })
        };

        let mut stream_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        self.tracked_stream_tasks.store(0, Ordering::SeqCst);

        loop {
            let shutdown_notified = self.shutdown_notify.notified();
            tokio::pin!(shutdown_notified);
            shutdown_notified.as_mut().enable();
            if self.shutdown_requested.load(Ordering::SeqCst) {
                info!("graceful Shutdown requested");
                break;
            }
            tokio::select! {
                biased;
                () = &mut shutdown_notified => {
                    info!("graceful Shutdown requested");
                    break;
                }
                Some(_) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                    self.tracked_stream_tasks
                        .store(stream_tasks.len(), Ordering::SeqCst);
                }
                maybe_stream = mux.accept_stream() => {
                    while stream_tasks.try_join_next().is_some() {}
                    let Some(stream) = maybe_stream else {
                        self.tracked_stream_tasks
                            .store(stream_tasks.len(), Ordering::SeqCst);
                        info!("StreamMux closed by remote transport");
                        break;
                    };
                    let daemon = Arc::clone(self);
                    stream_tasks.spawn(async move {
                        daemon.dispatch_stream(stream).await;
                    });
                    self.tracked_stream_tasks
                        .store(stream_tasks.len(), Ordering::SeqCst);
                }
            }
        }

        expiry_task.abort();

        let report = if self.shutdown_requested.load(Ordering::SeqCst) {
            let params = self
                .shutdown_params
                .lock()
                .expect("shutdown params lock")
                .take()
                .unwrap_or(ShutdownTrigger {
                    grace_ms: 2_000,
                    fstrim: false,
                });

            // 1. Drain active sessions cleanly within grace window (plus any
            //    already drained inside `ControlMessage::Shutdown` pre-check).
            let sessions_drained = self.pre_drained_sessions.swap(0, Ordering::SeqCst)
                + self
                    .session_manager
                    .drain_all_sessions(params.grace_ms)
                    .await;

            // 2. Replicate final session deltas over the control stream (if open).
            let final_sync_chunks_sent = self.replicate_final_deltas().await;

            // 3. Cleanly abort/detach any remaining FUSE mounts.
            let _ = self.fuse_watchdog.abort_all_on_disconnect();

            // 4. Invoke fstrim on `/home/dev` if requested.
            let (fstrim_invoked, fstrim_trimmed_bytes) = if params.fstrim {
                match self.os_ops.fstrim(&self.config.home_dir) {
                    Ok(bytes) => {
                        info!(
                            home = %self.config.home_dir.display(),
                            trimmed_bytes = bytes,
                            "fstrim completed on guest home"
                        );
                        (true, bytes)
                    }
                    Err(err) => {
                        warn!(
                            home = %self.config.home_dir.display(),
                            error = %err,
                            "fstrim failed on guest home"
                        );
                        (true, 0)
                    }
                }
            } else {
                (false, 0)
            };

            // 5. Flush dirty ext4 buffers and cleanly unmount (or remount RO)
            // `/home/dev` BEFORE closing `StreamMux`, so host observing EOF
            // guarantees all session transcripts are durably committed on disk.
            if self.config.namespace_mode == NamespaceMode::LinuxKernel {
                let clean =
                    crate::init::sync_and_unmount_home(self.os_ops.as_ref(), &self.config.home_dir);
                if clean {
                    crate::init::mark_home_unmounted();
                    info!(
                        home = %self.config.home_dir.display(),
                        "synced and cleanly unmounted/quiesced guest home before shutdown"
                    );
                } else {
                    warn!(
                        home = %self.config.home_dir.display(),
                        "failed to cleanly unmount or remount-ro guest home; synced buffers best-effort"
                    );
                    self.os_ops.sync_fs();
                }
            } else {
                self.os_ops.sync_fs();
            }

            // Emit affirmative shutdown-ready confirmation BEFORE closing `mux`
            // so the host distinguishes an explicit safe guest shutdown from an
            // unexpected mid-recovery transport disconnect!
            let ctrl_writer = self
                .control_writer
                .lock()
                .expect("control writer lock")
                .clone();
            if let Some(w) = ctrl_writer {
                let ready_env = ControlEnvelope::new(
                    self.next_event_id.fetch_add(1, Ordering::Relaxed),
                    ControlMessage::SessionProjectionDrained {
                        session_id: "__shutdown_ready__".to_string(),
                        synced_chunks: 0,
                        synced_files: 0,
                    },
                );
                let _ = w.send_control(&ready_env).await;
            }

            mux.close().await;

            ShutdownReport {
                graceful: true,
                sessions_drained,
                final_sync_chunks_sent,
                fstrim_invoked,
                fstrim_trimmed_bytes,
                disconnect_fuse_aborts: Vec::new(),
                disconnect_stale_sessions: 0,
            }
        } else {
            // Host transport dropped unexpectedly!
            // Immediately execute Landmine #2 defense (abort all FUSE conns)
            // and mark every active session's quota.json `stale: true`.
            let disconnect_fuse_aborts = self.fuse_watchdog.abort_all_on_disconnect();
            let stale_results = self
                .status_registry
                .mark_all_stale_on_disconnect(now_unix_secs());
            let disconnect_stale_sessions = stale_results.iter().filter(|(_, r)| r.is_ok()).count();

            let sessions_drained = self.session_manager.drain_all_sessions(500).await;
            self.os_ops.sync_fs();
            mux.close().await;

            ShutdownReport {
                graceful: false,
                sessions_drained,
                final_sync_chunks_sent: 0,
                fstrim_invoked: false,
                fstrim_trimmed_bytes: 0,
                disconnect_fuse_aborts,
                disconnect_stale_sessions,
            }
        };

        stream_tasks.abort_all();
        self.tracked_stream_tasks.store(0, Ordering::SeqCst);
        if let Some(h) = exit_forwarder {
            h.abort();
        }
        self.session_manager.detach_mux();
        *self.control_writer.lock().expect("control writer lock") = None;

        Ok(report)
    }

    fn spawn_exit_forwarder(self: &Arc<Self>) -> Option<JoinHandle<()>> {
        let mut rx = self.exit_rx.lock().expect("exit rx lock").take()?;
        let daemon = Arc::clone(self);
        Some(tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let writer = daemon
                    .control_writer
                    .lock()
                    .expect("control writer lock")
                    .clone();
                if let Some(w) = writer {
                    if let Some(reason) = ev.recovery_failed_reason {
                        let err_id = daemon.next_event_id.fetch_add(1, Ordering::Relaxed);
                        let err_env = ControlEnvelope::new(
                            err_id,
                            ControlMessage::Error {
                                code: "E_PHANTOM_RECOVERY_FAILED".to_string(),
                                message: reason,
                            },
                        );
                        let _ = w.send_control(&err_env).await;
                    }
                    let id = daemon.next_event_id.fetch_add(1, Ordering::Relaxed);
                    let env = ControlEnvelope::new(
                        id,
                        ControlMessage::SessionExited {
                            session_id: ev.session_id,
                            exit_code: ev.exit_code,
                            signal: ev.signal,
                            stderr: ev.stderr,
                        },
                    );
                    let _ = w.send_control(&env).await;
                }
            }
        }))
    }

    async fn dispatch_stream(self: &Arc<Self>, stream: MuxStream) {
        match stream.channel() {
            ChannelKind::Control => self.handle_control_stream(stream).await,
            ChannelKind::StatusPush => self.handle_status_stream(stream).await,
            ChannelKind::InboxPush => self.handle_inbox_stream(stream).await,
            ChannelKind::Pty => self.handle_pty_stream(stream).await,
            ChannelKind::Exec => self.handle_exec_stream(stream).await,
            ChannelKind::NetFrame => self.handle_net_stream(stream).await,
            ChannelKind::SessionSync => self.handle_session_sync_stream(stream).await,
            other => {
                debug!(channel = ?other, stream_id = stream.id(), "ignoring unhandled channel");
            }
        }
    }

    async fn handle_control_stream(self: &Arc<Self>, stream: MuxStream) {
        let (reader, writer) = stream.split();
        let writer = Arc::new(writer);
        *self.control_writer.lock().expect("control writer lock") = Some(Arc::clone(&writer));

        loop {
            let envelope = match reader.recv_control().await {
                Ok(Some(env)) => env,
                Ok(None) => break,
                Err(err) => {
                    debug!(error = %err, "control stream ended");
                    break;
                }
            };

            let req_id = envelope.id;
            let reply = self
                .handle_control_message(req_id, envelope.payload, &writer)
                .await;
            if let Some(msg) = reply {
                let resp = ControlEnvelope::new(req_id, msg);
                if writer.send_control(&resp).await.is_err() {
                    break;
                }
            }
            if self.shutdown_requested.load(Ordering::SeqCst) {
                break;
            }
        }
    }

    async fn handle_control_message(
        self: &Arc<Self>,
        req_id: u64,
        msg: ControlMessage,
        writer: &Arc<MuxStreamWriter>,
    ) -> Option<ControlMessage> {
        match msg {
            ControlMessage::Hello {
                protocol_version,
                vm_epoch,
                account_key,
                ..
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    return Some(ControlMessage::Error {
                        code: "E_PROTOCOL_VERSION".to_string(),
                        message: format!(
                            "unsupported protocol version {protocol_version}, expected {PROTOCOL_VERSION}"
                        ),
                    });
                }
                if !account_key.is_empty() {
                    *self
                        .active_account_key
                        .lock()
                        .expect("active account key lock") = account_key.clone();
                    let mut coord = self.sync_coordinator.lock().expect("sync coordinator lock");
                    coord.bind_default_account_key(&account_key);
                    if self.config.auto_discover_sync_sources {
                        let _ =
                            coord.refresh_discovered_sources(&self.config.home_dir, &account_key);
                    }
                }
                Some(ControlMessage::HelloAck {
                    vm_epoch: if vm_epoch > 0 {
                        vm_epoch
                    } else {
                        self.config.vm_epoch
                    },
                    guest_version: self.config.guest_version.clone(),
                    capabilities: vec![
                        "mntns".to_string(),
                        "netns".to_string(),
                        "pty".to_string(),
                        "exec".to_string(),
                        "gateway-proxy".to_string(),
                        "fuse-watchdog".to_string(),
                        "status-atomic".to_string(),
                        "workflow-assets".to_string(),
                        "jsonl-sync".to_string(),
                        "sqlite-online-backup".to_string(),
                        "fstrim".to_string(),
                        "regional-fs-sync".to_string(),
                        "home-session-seed".to_string(),
                        "workflow-sync-truncated".to_string(),
                        "exec-stderr".to_string(),
                        "session-projection-v1".to_string(),
                    ],
                })
            }

            ControlMessage::StartSession {
                session_id,
                agent,
                argv,
                env,
                guest_cwd,
                term,
                cols,
                rows,
                workstation_enabled,
                read_only_workspace,
                prompt_file_path,
                prompt_content,
                gateway_loopback_port,
                session_token: _,
                timezone,
                locale,
                strict_region,
                workstation_host_os,
                workstation_host_arch,
                workstation_shell,
                workstation_mode,
                ephemeral_session_mount_relpath,
            } => {
                let spec = StartSessionSpec {
                    session_id: session_id.clone(),
                    agent,
                    argv,
                    env,
                    guest_cwd,
                    term,
                    cols,
                    rows,
                    workstation_enabled,
                    read_only_workspace,
                    prompt_file_path,
                    prompt_content,
                    gateway_loopback_port,
                    timezone,
                    locale,
                    strict_region,
                    workstation_host_os,
                    workstation_host_arch,
                    workstation_shell,
                    workstation_mode,
                    ephemeral_session_mount_relpath,
                };
                match self.session_manager.start_session(spec).await {
                    Ok(ctx) => Some(ControlMessage::SessionStarted {
                        session_id: ctx.session_id.clone(),
                        pid: ctx.pid,
                    }),
                    Err(err) => Some(ControlMessage::Error {
                        code: "E_START_SESSION".to_string(),
                        message: err.to_string(),
                    }),
                }
            }

            ControlMessage::PtyResize {
                session_id,
                cols,
                rows,
            } => {
                if let Some(ctx) = self.session_manager.get(&session_id) {
                    if let Err(err) = ctx.resize_pty(cols, rows) {
                        return Some(ControlMessage::Error {
                            code: "E_PTY_RESIZE".to_string(),
                            message: err.to_string(),
                        });
                    }
                    None
                } else {
                    Some(ControlMessage::Error {
                        code: "E_UNKNOWN_SESSION".to_string(),
                        message: format!("unknown session: {session_id}"),
                    })
                }
            }

            ControlMessage::SessionSignal { session_id, signal } => {
                if let Some(ctx) = self.session_manager.get(&session_id) {
                    if let Err(err) = ctx.send_signal(signal) {
                        return Some(ControlMessage::Error {
                            code: "E_SESSION_SIGNAL".to_string(),
                            message: err.to_string(),
                        });
                    }
                    None
                } else {
                    Some(ControlMessage::Error {
                        code: "E_UNKNOWN_SESSION".to_string(),
                        message: format!("unknown session: {session_id}"),
                    })
                }
            }

            ControlMessage::CancelSession { session_id } => {
                if let Err(err) = self.session_manager.cancel_session(&session_id) {
                    Some(ControlMessage::Error {
                        code: "E_CANCEL_SESSION".to_string(),
                        message: err.to_string(),
                    })
                } else {
                    None
                }
            }

            ControlMessage::MountGrant {
                session_id,
                mount_id,
                mount_point,
                export_name,
                read_only,
                ssh_user,
                ssh_private_key_openssh,
                ssh_host_pubkey_openssh,
            } => {
                let mgr = Arc::clone(&self.session_manager);
                let sid = session_id.clone();
                let mid = mount_id.clone();
                let res = tokio::task::spawn_blocking(move || {
                    mgr.grant_mount(MountGrantSpec {
                        session_id: sid,
                        mount_id: mid,
                        mount_point,
                        export_name,
                        read_only,
                        ssh_user,
                        ssh_private_key_openssh,
                        ssh_host_pubkey_openssh,
                        explicit_conn_id: None,
                    })
                })
                .await;
                match res {
                    Ok(Ok(_handle)) => Some(ControlMessage::MountGrantAck {
                        session_id,
                        mount_id,
                        ok: true,
                        error: None,
                    }),
                    Ok(Err(err)) => Some(ControlMessage::MountGrantAck {
                        session_id,
                        mount_id,
                        ok: false,
                        error: Some(err.to_string()),
                    }),
                    Err(join_err) => Some(ControlMessage::MountGrantAck {
                        session_id,
                        mount_id,
                        ok: false,
                        error: Some(format!("mount runner task failed: {join_err}")),
                    }),
                }
            }

            ControlMessage::RevokeGrant {
                session_id,
                mount_id,
                force_abort_fuse,
            } => {
                let mgr = Arc::clone(&self.session_manager);
                let sid = session_id.clone();
                let mid = mount_id.clone();
                let res = tokio::task::spawn_blocking(move || {
                    mgr.revoke_mount(&sid, &mid, force_abort_fuse)
                })
                .await;
                match res {
                    Ok(Ok(outcome)) => Some(ControlMessage::RevokeGrantAck {
                        session_id,
                        mount_id,
                        aborted: outcome.aborted,
                    }),
                    Ok(Err(err)) => Some(ControlMessage::Error {
                        code: "E_REVOKE_GRANT".to_string(),
                        message: err.to_string(),
                    }),
                    Err(join_err) => Some(ControlMessage::Error {
                        code: "E_REVOKE_GRANT".to_string(),
                        message: format!("revoke runner task failed: {join_err}"),
                    }),
                }
            }

            ControlMessage::WorkstationBarrier {
                session_id,
                phase,
                changed_paths,
                overflow_subtree,
            } => {
                let mgr = Arc::clone(&self.session_manager);
                let sid = session_id.clone();
                let res = tokio::task::spawn_blocking(move || {
                    mgr.handle_workstation_barrier(
                        &sid,
                        phase,
                        &changed_paths,
                        overflow_subtree.as_deref(),
                    )
                })
                .await;
                match res {
                    Ok(Ok(seq)) => Some(ControlMessage::BarrierAck { session_id, seq }),
                    Ok(Err(err)) => Some(ControlMessage::Error {
                        code: "E_BARRIER".to_string(),
                        message: err.to_string(),
                    }),
                    Err(join_err) => Some(ControlMessage::Error {
                        code: "E_BARRIER".to_string(),
                        message: format!("barrier runner task failed: {join_err}"),
                    }),
                }
            }

            ControlMessage::StatusSnapshot {
                schema_version,
                session_id,
                lease_generation,
                sequence,
                updated_at_unix,
                expires_at_unix,
                stale,
                account_label,
                workspace_label,
                platform,
                account_type,
                auth_mode,
                payload_json,
            } => {
                let input = StatusSnapshotInput {
                    schema_version,
                    session_id,
                    lease_generation,
                    sequence,
                    updated_at_unix,
                    expires_at_unix,
                    stale,
                    account_label,
                    workspace_label,
                    platform,
                    account_type,
                    auth_mode,
                    payload_json,
                };
                match self.status_registry.apply_snapshot(input, now_unix_secs()) {
                    Ok(_) => None,
                    Err(err) => Some(ControlMessage::Error {
                        code: "E_STATUS_SNAPSHOT".to_string(),
                        message: err.to_string(),
                    }),
                }
            }

            ControlMessage::InboxDeliver {
                session_id,
                file_id: _,
                filename,
                sha256_hex,
                size_bytes,
                mime: _,
                data_b64,
            } => Some(self.handle_inbox_deliver(
                &session_id,
                &filename,
                &sha256_hex,
                size_bytes,
                &data_b64,
            )),

            ControlMessage::InboxPurge { session_id } => {
                if let Some(ctx) = self.session_manager.get(&session_id) {
                    if let Err(err) = ctx.purge_inbox() {
                        return Some(ControlMessage::Error {
                            code: "E_INBOX_PURGE".to_string(),
                            message: err.to_string(),
                        });
                    }
                    None
                } else {
                    Some(ControlMessage::Error {
                        code: "E_UNKNOWN_SESSION".to_string(),
                        message: format!("unknown session: {session_id}"),
                    })
                }
            }

            ControlMessage::WorkflowAssetSync {
                session_id,
                generation,
                files,
                truncated,
            } => {
                let Some(ctx) = self.session_manager.get(&session_id) else {
                    return Some(ControlMessage::Error {
                        code: "E_UNKNOWN_SESSION".to_string(),
                        message: format!("unknown session: {session_id}"),
                    });
                };
                // R9 P1-06: Only prune stale previously-managed files when the sender
                // affirmatively signals a complete generation (`Some(false)`). Both
                // `Some(true)` (explicit truncation) AND `None` (legacy `87434fb`
                // client or stripped by legacy `87434fb` relay) preserve existing files!
                let preserve_existing_managed = truncated != Some(false);
                match ctx.apply_workflow_assets_with_truncation(
                    generation,
                    &files,
                    preserve_existing_managed,
                ) {
                    Ok(_) => None,
                    Err(err) => Some(ControlMessage::Error {
                        code: "E_WORKFLOW_ASSET".to_string(),
                        message: err.to_string(),
                    }),
                }
            }

            ControlMessage::SeedHomeFileChunk {
                session_id,
                rel_path,
                offset,
                total_bytes,
                sha256_hex,
                mtime_secs,
                data_b64,
                eof,
            } => match self.session_manager.seed_home_file_chunk(
                &session_id,
                &rel_path,
                offset,
                total_bytes,
                &sha256_hex,
                mtime_secs,
                &data_b64,
                eof,
            ) {
                Ok(status) => Some(ControlMessage::SeedHomeFileAck {
                    session_id,
                    rel_path,
                    status,
                    error: None,
                }),
                Err(err) => Some(ControlMessage::SeedHomeFileAck {
                    session_id,
                    rel_path,
                    status: "error".to_string(),
                    error: Some(err.to_string()),
                }),
            },

            ControlMessage::SessionSyncRequest {
                account_key,
                provider,
                since_generation,
            } => {
                let chunks =
                    self.collect_sync_chunks(Some(&account_key), Some(&provider), since_generation);
                for chunk in chunks {
                    let env = ControlEnvelope::new(req_id, chunk);
                    if writer.send_control(&env).await.is_err() {
                        break;
                    }
                }
                None
            }

            ControlMessage::SessionSyncAck {
                generation,
                offset,
                durable,
            } => match self.apply_sync_ack(generation, offset, durable) {
                Ok(_) => None,
                Err(err) => Some(ControlMessage::Error {
                    code: "E_SYNC_ACK".to_string(),
                    message: err.to_string(),
                }),
            },

            ControlMessage::Shutdown { grace_ms, fstrim } => {
                // Drain active sessions and wait for any active phantom drain/recovery
                // barrier BEFORE accepting Shutdown so unpreserved volatile tmpfs data
                // can NEVER be silently destroyed by VM teardown.
                let drained = self.session_manager.drain_all_sessions(grace_ms).await;
                self.pre_drained_sessions
                    .fetch_add(drained, Ordering::SeqCst);
                if self.session_manager.has_active_phantom_sessions() {
                    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(13);
                    while self.session_manager.has_active_phantom_sessions()
                        && tokio::time::Instant::now() < wait_deadline
                    {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
                if self.session_manager.has_unpreserved_phantoms() {
                    self.session_manager.retry_preserve_unpreserved_phantoms();
                }
                if self.session_manager.has_active_or_unpreserved_phantoms() {
                    let retained = self.session_manager.snapshot_unpreserved_phantoms();
                    let sids: Vec<&str> = retained.iter().map(|e| e.session_id.as_str()).collect();
                    return Some(ControlMessage::Error {
                        code: "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA".to_string(),
                        message: format!(
                            "refusing Shutdown: unpreserved session data remains in volatile phantom tmpfs (sessions: [{}]); recover via __phantom_recovery__ or free /home/dev before terminating VM",
                            sids.join(", ")
                        ),
                    });
                }
                *self.shutdown_params.lock().expect("shutdown params lock") =
                    Some(ShutdownTrigger {
                        grace_ms: 0,
                        fstrim,
                    });
                self.shutdown_requested.store(true, Ordering::SeqCst);
                self.shutdown_notify.notify_waiters();
                None
            }

            other => Some(ControlMessage::Error {
                code: "E_UNEXPECTED_MESSAGE".to_string(),
                message: format!("unexpected control message: {other:?}"),
            }),
        }
    }

    fn handle_inbox_deliver(
        &self,
        session_id: &str,
        filename: &str,
        sha256_hex: &str,
        size_bytes: u64,
        data_b64: &str,
    ) -> ControlMessage {
        let Some(ctx) = self.session_manager.get(session_id) else {
            return ControlMessage::InboxDeliverAck {
                session_id: session_id.to_string(),
                guest_path: String::new(),
                ok: false,
                error: Some(format!("unknown session: {session_id}")),
            };
        };
        match ctx.deliver_inbox_file(filename, sha256_hex, size_bytes, data_b64) {
            Ok(guest_path) => ControlMessage::InboxDeliverAck {
                session_id: session_id.to_string(),
                guest_path,
                ok: true,
                error: None,
            },
            Err(err) => ControlMessage::InboxDeliverAck {
                session_id: session_id.to_string(),
                guest_path: String::new(),
                ok: false,
                error: Some(err.to_string()),
            },
        }
    }

    async fn handle_status_stream(self: &Arc<Self>, stream: MuxStream) {
        let (reader, writer) = stream.split();
        while let Ok(Some(env)) = reader.recv_control().await {
            let req_id = env.id;
            if let ControlMessage::StatusSnapshot {
                schema_version,
                session_id,
                lease_generation,
                sequence,
                updated_at_unix,
                expires_at_unix,
                stale,
                account_label,
                workspace_label,
                platform,
                account_type,
                auth_mode,
                payload_json,
            } = env.payload
            {
                let input = StatusSnapshotInput {
                    schema_version,
                    session_id,
                    lease_generation,
                    sequence,
                    updated_at_unix,
                    expires_at_unix,
                    stale,
                    account_label,
                    workspace_label,
                    platform,
                    account_type,
                    auth_mode,
                    payload_json,
                };
                if let Err(err) = self.status_registry.apply_snapshot(input, now_unix_secs()) {
                    let err_env = ControlEnvelope::new(
                        req_id,
                        ControlMessage::Error {
                            code: "E_STATUS_SNAPSHOT".to_string(),
                            message: err.to_string(),
                        },
                    );
                    let _ = writer.send_control(&err_env).await;
                }
            }
        }
    }

    async fn handle_inbox_stream(self: &Arc<Self>, stream: MuxStream) {
        let (reader, writer) = stream.split();
        while let Ok(Some(env)) = reader.recv_control().await {
            let req_id = env.id;
            match env.payload {
                ControlMessage::InboxDeliver {
                    session_id,
                    file_id: _,
                    filename,
                    sha256_hex,
                    size_bytes,
                    mime: _,
                    data_b64,
                } => {
                    let ack = self.handle_inbox_deliver(
                        &session_id,
                        &filename,
                        &sha256_hex,
                        size_bytes,
                        &data_b64,
                    );
                    let resp = ControlEnvelope::new(req_id, ack);
                    if writer.send_control(&resp).await.is_err() {
                        break;
                    }
                }
                ControlMessage::InboxPurge { session_id } => {
                    if let Some(ctx) = self.session_manager.get(&session_id) {
                        let _ = ctx.purge_inbox();
                    }
                }
                _ => {}
            }
        }
    }

    async fn handle_pty_stream(self: &Arc<Self>, stream: MuxStream) {
        let Ok(Some(first)) = stream.recv().await else {
            return;
        };
        let Ok(bind) = StreamBind::decode_bytes(&first) else {
            let _ = stream.cancel().await;
            return;
        };
        if let Some(ctx) = self.session_manager.get(&bind.session_id) {
            if let Err(err) = ctx.attach_pty_stream(stream) {
                warn!(session_id = %bind.session_id, error = %err, "failed to attach PTY stream");
            }
        } else {
            let _ = stream.cancel().await;
        }
    }

    async fn handle_exec_stream(self: &Arc<Self>, stream: MuxStream) {
        let Ok(Some(first)) = stream.recv().await else {
            return;
        };
        let Ok(bind) = StreamBind::decode_bytes(&first) else {
            let _ = stream.cancel().await;
            return;
        };
        if let Some(ctx) = self.session_manager.get(&bind.session_id) {
            if let Err(err) = ctx.attach_exec_stream(stream) {
                warn!(session_id = %bind.session_id, error = %err, "failed to attach Exec stream");
            }
        } else {
            let _ = stream.cancel().await;
        }
    }

    async fn handle_net_stream(self: &Arc<Self>, stream: MuxStream) {
        let Ok(Some(first)) = stream.recv().await else {
            return;
        };
        let Ok(bind) = StreamBind::decode_bytes(&first) else {
            let _ = stream.cancel().await;
            return;
        };
        if let Some(ctx) = self.session_manager.get(&bind.session_id) {
            ctx.attach_net_stream(stream);
        } else {
            let _ = stream.cancel().await;
        }
    }

    async fn handle_session_sync_stream(self: &Arc<Self>, stream: MuxStream) {
        let (reader, writer) = stream.split();
        while let Ok(Some(env)) = reader.recv_control().await {
            let req_id = env.id;
            match env.payload {
                ControlMessage::SessionSyncRequest {
                    account_key,
                    provider,
                    since_generation,
                } => {
                    if provider == "__phantom_recovery__" {
                        self.run_phantom_recovery_stream(req_id, &account_key, &reader, &writer)
                            .await;
                        break;
                    }
                    let chunks = self.collect_sync_chunks(
                        Some(&account_key),
                        Some(&provider),
                        since_generation,
                    );
                    for chunk in chunks {
                        let out = ControlEnvelope::new(req_id, chunk);
                        if writer.send_control(&out).await.is_err() {
                            return;
                        }
                    }
                }
                ControlMessage::SessionSyncAck {
                    generation,
                    offset,
                    durable,
                } => {
                    if let Err(err) = self.apply_sync_ack(generation, offset, durable) {
                        let out = ControlEnvelope::new(
                            req_id,
                            ControlMessage::Error {
                                code: "E_SYNC_ACK".to_string(),
                                message: err.to_string(),
                            },
                        );
                        if writer.send_control(&out).await.is_err() {
                            return;
                        }
                    }
                }
                ControlMessage::SessionProjectionWatch {
                    session_id,
                    account_key,
                    provider,
                } => {
                    self.run_live_phantom_projection_watch(
                        req_id,
                        &session_id,
                        &account_key,
                        &provider,
                        &reader,
                        &writer,
                    )
                    .await;
                    break;
                }
                _ => {}
            }
        }
        let _ = writer.finish().await;
    }

    async fn run_live_phantom_projection_watch(
        self: &Arc<Self>,
        req_id: u64,
        session_id: &str,
        account_key: &str,
        provider: &str,
        reader: &berth_protocol::MuxStreamReader,
        writer: &berth_protocol::MuxStreamWriter,
    ) {
        let Some(ctx) = self.session_manager.get(session_id) else {
            let _ = writer
                .send_control(&ControlEnvelope::new(
                    req_id,
                    ControlMessage::Error {
                        code: "E_UNKNOWN_SESSION".to_string(),
                        message: format!("unknown session '{session_id}' for projection watch"),
                    },
                ))
                .await;
            return;
        };
        let (Some(phantom_dir), Some(mount_rel)) = (
            ctx.paths.session_phantom_dir.clone(),
            ctx.paths.session_phantom_mount_relpath.clone(),
        ) else {
            let _ = writer
                .send_control(&ControlEnvelope::new(
                    req_id,
                    ControlMessage::Error {
                        code: "E_NO_PHANTOM".to_string(),
                        message: format!(
                            "session '{session_id}' does not have an ephemeral phantom mount"
                        ),
                    },
                ))
                .await;
            return;
        };

        let (mut child_exited_rx, drained_tx) = ctx.attach_phantom_watcher();
        let baselines = ctx.snapshot_phantom_baselines();
        let baseline_count = u32::try_from(baselines.len()).unwrap_or(u32::MAX);
        let mut replicator = PhantomSessionReplicator::new(account_key, provider, &baselines);

        if writer
            .send_control(&ControlEnvelope::new(
                req_id,
                ControlMessage::SessionProjectionReady {
                    session_id: session_id.to_string(),
                    baseline_files: baseline_count,
                },
            ))
            .await
            .is_err()
        {
            let _ = drained_tx.send(crate::session::PhantomDrainOutcome::Incomplete {
                committed_digests: replicator.snapshot_committed_digests(),
                failed_paths: std::collections::BTreeSet::new(),
            });
            return;
        }

        let mut total_chunks = 0u64;
        let mut synced_files: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut failed_paths: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut host_closed = false;
        let mut deadline_exceeded = false;

        loop {
            // Sample shared exit deadline BEFORE scanning so a final write
            // immediately preceding child exit can NEVER slip between an empty
            // scan and the exit check.
            let exited_before_scan = *child_exited_rx.borrow();
            let mut did_work = false;
            let mut had_scan_error = false;
            loop {
                // Re-sample live deadline inside the inner loop so an exit that
                // fires mid-pass immediately bounds every subsequent chunk send
                // and ACK wait to the shared drain deadline.
                let active_deadline = exited_before_scan.or_else(|| *child_exited_rx.borrow());
                if let Some(deadline) = active_deadline
                    && tokio::time::Instant::now() >= deadline
                {
                    deadline_exceeded = true;
                    break;
                }
                let batch = match replicator.poll_next_batch(
                    &phantom_dir,
                    &mount_rel,
                    &failed_paths,
                    exited_before_scan.is_some(),
                ) {
                    crate::session_sync::PhantomPollOutcome::Batch(b) => b,
                    crate::session_sync::PhantomPollOutcome::Error { rel_path, message } => {
                        warn!(
                            session_id = %session_id,
                            rel_path = %rel_path,
                            error = %message,
                            "phantom scan/poll failed"
                        );
                        failed_paths.insert(rel_path);
                        had_scan_error = true;
                        if active_deadline.is_some() {
                            if failed_paths.contains(&mount_rel) {
                                break;
                            }
                            continue;
                        }
                        break;
                    }
                    crate::session_sync::PhantomPollOutcome::Clean => break,
                };
                did_work = true;
                let batch_len = batch.chunks.len() as u64;
                for chunk in batch.chunks {
                    let env = ControlEnvelope::new(
                        self.next_event_id.fetch_add(1, Ordering::Relaxed),
                        chunk,
                    );
                    let send_timeout =
                        match exited_before_scan.or_else(|| *child_exited_rx.borrow()) {
                            Some(deadline) => {
                                let rem =
                                    deadline.saturating_duration_since(tokio::time::Instant::now());
                                if rem.is_zero() {
                                    deadline_exceeded = true;
                                    failed_paths.insert(batch.rel_path.clone());
                                    break;
                                }
                                rem.min(std::time::Duration::from_secs(8))
                            }
                            None => std::time::Duration::from_secs(8),
                        };
                    match tokio::time::timeout(send_timeout, writer.send_control(&env)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            host_closed = true;
                            break;
                        }
                        Err(_) => {
                            if exited_before_scan
                                .or_else(|| *child_exited_rx.borrow())
                                .is_some_and(|d| tokio::time::Instant::now() >= d)
                            {
                                deadline_exceeded = true;
                            }
                            failed_paths.insert(batch.rel_path.clone());
                            break;
                        }
                    }
                }
                if host_closed || deadline_exceeded || failed_paths.contains(&batch.rel_path) {
                    if host_closed || deadline_exceeded {
                        break;
                    }
                    continue;
                }
                // Coordinate per-batch ACK timeout with the live shared deadline
                // so multiple slow batches NEVER overrun staging cleanup.
                let live_deadline = exited_before_scan.or_else(|| *child_exited_rx.borrow());
                let ack_timeout = match live_deadline {
                    Some(deadline) => {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            deadline_exceeded = true;
                            failed_paths.insert(batch.rel_path);
                            break;
                        }
                        rem.min(std::time::Duration::from_secs(8))
                    }
                    None => std::time::Duration::from_secs(8),
                };
                let ack_res = tokio::time::timeout(ack_timeout, reader.recv_control()).await;
                match ack_res {
                    Ok(Ok(Some(ack_env))) => match ack_env.payload {
                        ControlMessage::SessionSyncAck {
                            generation,
                            offset,
                            durable,
                        } => {
                            let applied = replicator.apply_ack(
                                &batch.rel_path,
                                batch.is_jsonl,
                                generation,
                                offset,
                                durable,
                            );
                            if matches!(applied, Ok(true)) {
                                total_chunks = total_chunks.saturating_add(batch_len);
                                failed_paths.remove(&batch.rel_path);
                                synced_files.insert(batch.rel_path);
                            } else {
                                failed_paths.insert(batch.rel_path);
                            }
                        }
                        _ => {
                            failed_paths.insert(batch.rel_path);
                        }
                    },
                    Ok(Ok(None)) | Ok(Err(_)) => {
                        host_closed = true;
                        break;
                    }
                    Err(_) => {
                        warn!(
                            session_id = %session_id,
                            rel_path = %batch.rel_path,
                            "timed out waiting for host durable SessionSyncAck during phantom watch"
                        );
                        if exited_before_scan
                            .or_else(|| *child_exited_rx.borrow())
                            .is_some_and(|d| tokio::time::Instant::now() >= d)
                        {
                            deadline_exceeded = true;
                        }
                        failed_paths.insert(batch.rel_path);
                    }
                }
            }

            if host_closed || deadline_exceeded {
                break;
            }
            if exited_before_scan.is_some() {
                // Only exit once a complete scan initiated AFTER observing child
                // exit found zero remaining eligible dirty batches and no errors.
                if did_work && failed_paths.is_empty() && !had_scan_error {
                    continue;
                }
                break;
            }
            // Retry transiently failed paths on subsequent live ticks while the
            // child is still running, after backing off for one poll interval.
            let had_pass_failures = !failed_paths.is_empty() || had_scan_error;
            if !failed_paths.is_empty() {
                failed_paths.clear();
            }
            if did_work && !had_pass_failures {
                tokio::task::yield_now().await;
                continue;
            }

            let wait_dur = std::time::Duration::from_millis(250);
            tokio::select! {
                _ = child_exited_rx.changed() => {}
                _ = tokio::time::sleep(wait_dur) => {}
            }
        }

        let drain_clean = !host_closed && !deadline_exceeded && failed_paths.is_empty();
        if !host_closed {
            let terminal_msg = if !drain_clean {
                let reason = if deadline_exceeded {
                    format!(
                        "phantom session drain barrier expired for '{session_id}' ({} file(s) incomplete)",
                        failed_paths.len()
                    )
                } else {
                    format!(
                        "phantom session drain incomplete for '{session_id}': {} file(s) failed, rejected, or timed out",
                        failed_paths.len()
                    )
                };
                ControlMessage::Error {
                    code: "E_PROJECTION_DRAIN_INCOMPLETE".to_string(),
                    message: reason,
                }
            } else {
                ControlMessage::SessionProjectionDrained {
                    session_id: session_id.to_string(),
                    synced_chunks: total_chunks,
                    synced_files: u32::try_from(synced_files.len()).unwrap_or(u32::MAX),
                }
            };
            let _ = writer
                .send_control(&ControlEnvelope::new(
                    self.next_event_id.fetch_add(1, Ordering::Relaxed),
                    terminal_msg,
                ))
                .await;
            let _ = writer.finish().await;
            // Wait briefly for the host to finish reading the terminal frame
            // and close its write half (`FIN`) so dropping `StreamHandle` does not
            // emit an urgent `CANCEL`/`RST` that discards the buffered final frame.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while let Ok(Some(_)) = reader.recv().await {}
            })
            .await;
        }
        let outcome = if drain_clean {
            crate::session::PhantomDrainOutcome::Clean
        } else {
            let committed_digests = replicator.snapshot_committed_digests();
            crate::session::PhantomDrainOutcome::Incomplete {
                committed_digests,
                failed_paths,
            }
        };
        let _ = drained_tx.send(outcome);
    }

    async fn run_phantom_recovery_stream(
        self: &Arc<Self>,
        req_id: u64,
        account_key: &str,
        reader: &berth_protocol::MuxStreamReader,
        writer: &berth_protocol::MuxStreamWriter,
    ) {
        use base64::Engine as _;
        use std::io::Read as _;

        let entries = self.session_manager.snapshot_unpreserved_phantoms();
        let mut total_chunks = 0u64;
        let mut recovered_files = 0u32;
        let mut had_error = false;

        'entries: for entry in entries {
            let targets: Vec<PathBuf> =
                if entry.pending_known && !entry.pending_rel_paths.is_empty() {
                    entry.pending_rel_paths.iter().cloned().collect()
                } else {
                    match PhantomSessionReplicator::reconcile_unreplicated_phantom_files(
                        &entry.phantom_dir,
                        &entry.mount_relpath,
                        &std::collections::BTreeMap::new(),
                        &std::collections::BTreeMap::new(),
                        &std::collections::BTreeSet::new(),
                    ) {
                        Ok(t) => {
                            // Register the FULL verified rescanned inventory BEFORE
                            // streaming file #1 so the first ACK can NEVER clean up
                            // the phantom mount before remaining files are sent!
                            let pending_set: std::collections::BTreeSet<PathBuf> =
                                t.iter().cloned().collect();
                            self.session_manager
                                .set_unpreserved_pending_paths(&entry.session_id, pending_set);
                            t
                        }
                        Err(_) => {
                            had_error = true;
                            continue;
                        }
                    }
                };

            for rel in targets {
                let abs = entry.phantom_dir.join(&rel);
                let Ok(meta) = std::fs::symlink_metadata(&abs) else {
                    had_error = true;
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    self.session_manager
                        .mark_unpreserved_file_recovered(&entry.session_id, &rel);
                    continue;
                }
                let total_bytes = meta.len();
                let Ok(mut file) = std::fs::File::open(&abs) else {
                    had_error = true;
                    continue;
                };
                let rel_posix = rel
                    .components()
                    .filter_map(|c| c.as_os_str().to_str())
                    .collect::<Vec<_>>()
                    .join("/");
                if rel_posix.is_empty() {
                    continue;
                }
                let wire_rel = format!("{}/{}", entry.session_id, rel_posix);
                let generation = self.next_event_id.fetch_add(1, Ordering::Relaxed);
                let mut offset = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                let mut send_ok = true;
                loop {
                    let n = match file.read(&mut buf) {
                        Ok(n) => n,
                        Err(_) => {
                            send_ok = false;
                            break;
                        }
                    };
                    if n == 0 && offset > 0 {
                        break;
                    }
                    let slice = &buf[..n];
                    let next_off = offset.saturating_add(n as u64);
                    let eof = next_off >= total_bytes || n == 0;
                    let chunk_msg = ControlMessage::SessionSyncChunk {
                        account_key: account_key.to_string(),
                        provider: "__phantom_recovery__".to_string(),
                        rel_path: wire_rel.clone(),
                        generation,
                        offset,
                        data_b64: base64::engine::general_purpose::STANDARD.encode(slice),
                        sha256_hex: crate::session_sync::sha256_hex(slice),
                        kind: berth_protocol::SyncArtifactKind::Transcript,
                        total_bytes: Some(total_bytes),
                        eof,
                    };
                    let env = ControlEnvelope::new(
                        self.next_event_id.fetch_add(1, Ordering::Relaxed),
                        chunk_msg,
                    );
                    if writer.send_control(&env).await.is_err() {
                        had_error = true;
                        break 'entries;
                    }
                    total_chunks = total_chunks.saturating_add(1);
                    offset = next_off;
                    if eof {
                        break;
                    }
                }
                if !send_ok {
                    had_error = true;
                    continue;
                }
                let ack = tokio::time::timeout(Duration::from_secs(8), reader.recv_control()).await;
                match ack {
                    Ok(Ok(Some(env))) => match env.payload {
                        ControlMessage::SessionSyncAck {
                            generation: ack_gen,
                            offset: ack_off,
                            durable: true,
                        } if ack_gen == generation && ack_off == offset => {
                            self.session_manager
                                .mark_unpreserved_file_recovered(&entry.session_id, &rel);
                            recovered_files = recovered_files.saturating_add(1);
                        }
                        _ => {
                            had_error = true;
                        }
                    },
                    _ => {
                        had_error = true;
                        break 'entries;
                    }
                }
            }
        }

        let terminal = if !had_error && !self.session_manager.has_unpreserved_phantoms() {
            ControlMessage::SessionProjectionDrained {
                session_id: "__phantom_recovery__".to_string(),
                synced_chunks: total_chunks,
                synced_files: recovered_files,
            }
        } else {
            ControlMessage::Error {
                code: "E_PHANTOM_RECOVERY_FAILED".to_string(),
                message: "one or more unpreserved phantom files were not durably acknowledged"
                    .to_string(),
            }
        };
        let _ = writer
            .send_control(&ControlEnvelope::new(req_id, terminal))
            .await;
        let _ = writer.finish().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Ok(Some(_)) = reader.recv().await {}
        })
        .await;
    }

    fn collect_sync_chunks(
        &self,
        account_filter: Option<&str>,
        provider_filter: Option<&str>,
        since_generation: u64,
    ) -> Vec<ControlMessage> {
        let discovery_acct = account_filter
            .filter(|a| !a.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                self.active_account_key
                    .lock()
                    .expect("active account key lock")
                    .clone()
            });

        let mut coord = self.sync_coordinator.lock().expect("sync coordinator lock");
        if self.config.auto_discover_sync_sources {
            let _ = coord.refresh_discovered_sources(&self.config.home_dir, &discovery_acct);
        }
        coord.poll_matching(account_filter, provider_filter, since_generation)
    }

    fn apply_sync_ack(
        &self,
        generation: u64,
        offset: u64,
        durable: bool,
    ) -> Result<Option<PendingSyncBatch>, crate::session_sync::SyncError> {
        let mut coord = self.sync_coordinator.lock().expect("sync coordinator lock");
        coord.apply_ack(generation, offset, durable)
    }

    async fn replicate_final_deltas(&self) -> usize {
        let chunks = self.collect_sync_chunks(None, None, 0);
        if chunks.is_empty() {
            return 0;
        }
        let writer = self
            .control_writer
            .lock()
            .expect("control writer lock")
            .clone();
        let Some(w) = writer else {
            return 0;
        };
        let mut sent = 0usize;
        for chunk in chunks {
            let id = self.next_event_id.fetch_add(1, Ordering::Relaxed);
            let env = ControlEnvelope::new(id, chunk);
            if w.send_control(&env).await.is_ok() {
                sent += 1;
            } else {
                break;
            }
        }
        sent
    }
}

/// Async Linux `AF_VSOCK` listener and stream for Micro-VM host transport.
#[cfg(target_os = "linux")]
pub mod vsock {
    #![allow(unsafe_code)]

    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    const AF_VSOCK: libc::c_int = 40;
    const VMADDR_CID_ANY: u32 = u32::MAX;

    #[repr(C)]
    struct SockAddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    /// Listening `AF_VSOCK` socket accepting host connections on `VMADDR_CID_ANY`.
    pub struct VsockListener {
        inner: AsyncFd<OwnedFd>,
    }

    /// Accepted full-duplex `AF_VSOCK` stream implementing Tokio `AsyncRead + AsyncWrite`.
    pub struct VsockStream {
        inner: AsyncFd<OwnedFd>,
    }

    impl VsockListener {
        pub fn bind(port: u32) -> io::Result<Self> {
            // SAFETY: Creating a non-blocking, close-on-exec AF_VSOCK stream socket.
            let raw = unsafe {
                libc::socket(
                    AF_VSOCK,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created valid socket fd.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };

            let addr = SockAddrVm {
                svm_family: AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: VMADDR_CID_ANY,
                svm_flags: 0,
                svm_zero: [0; 3],
            };
            // SAFETY: `addr` matches Linux `struct sockaddr_vm`.
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is bound and open.
            if unsafe { libc::listen(fd.as_raw_fd(), 16) } < 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `fd` is a uniquely owned, valid, non-blocking AF_VSOCK listener fd.
            Ok(Self {
                inner: unsafe { AsyncFd::register(fd)? },
            })
        }

        pub async fn accept(&self) -> io::Result<VsockStream> {
            loop {
                let mut guard = self.inner.readable().await?;
                let mut peer = SockAddrVm {
                    svm_family: 0,
                    svm_reserved1: 0,
                    svm_port: 0,
                    svm_cid: 0,
                    svm_flags: 0,
                    svm_zero: [0; 3],
                };
                let mut len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
                // SAFETY: `accept4` initializes `peer` and returns a new non-blocking fd.
                let raw = unsafe {
                    libc::accept4(
                        self.inner.as_raw_fd(),
                        (&raw mut peer).cast::<libc::sockaddr>(),
                        &raw mut len,
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if raw >= 0 {
                    // SAFETY: `raw` is a newly accepted valid fd.
                    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                    // SAFETY: `fd` is a uniquely owned, valid, non-blocking AF_VSOCK stream fd.
                    return Ok(VsockStream {
                        inner: unsafe { AsyncFd::register(fd)? },
                    });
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
        }
    }

    impl AsyncRead for VsockStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            loop {
                let mut guard = match self.inner.poll_read_ready(cx) {
                    Poll::Ready(Ok(g)) => g,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                let dst = buf.initialize_unfilled();
                // SAFETY: `dst` is writable initialized memory and fd is valid.
                let rc = unsafe {
                    libc::read(self.inner.as_raw_fd(), dst.as_mut_ptr().cast(), dst.len())
                };
                if rc >= 0 {
                    buf.advance(rc as usize);
                    return Poll::Ready(Ok(()));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Poll::Ready(Err(err));
            }
        }
    }

    impl AsyncWrite for VsockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            loop {
                let mut guard = match self.inner.poll_write_ready(cx) {
                    Poll::Ready(Ok(g)) => g,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                // SAFETY: `buf` is valid readable memory and fd is valid.
                let rc =
                    unsafe { libc::write(self.inner.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
                if rc >= 0 {
                    return Poll::Ready(Ok(rc as usize));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Poll::Ready(Err(err));
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            // SAFETY: Valid shutdown(fd, SHUT_WR).
            let rc = unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR) };
            if rc == 0 {
                Poll::Ready(Ok(()))
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOTCONN) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(err))
                }
            }
        }
    }
}
