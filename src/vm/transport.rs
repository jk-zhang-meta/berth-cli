//! Ergonomic typed wrapper around [`berth_protocol::StreamMux`] for host<->guest
//! Micro-VM communication, with a session-aware control event demultiplexer.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, watch};

use berth_protocol::{
    ChannelKind, ControlEnvelope, ControlMessage, MuxConfig, MuxMetrics, MuxStream, StreamMux,
};

use crate::vm::backend::{VmError, sha256_bytes_hex};

/// Typed payload for pushing a live status snapshot into the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub schema_version: u32,
    pub session_id: String,
    pub lease_generation: u64,
    pub sequence: u64,
    pub updated_at_unix: i64,
    pub expires_at_unix: Option<i64>,
    pub stale: bool,
    pub account_label: String,
    pub workspace_label: String,
    pub platform: String,
    pub account_type: String,
    pub auth_mode: String,
    pub payload_json: serde_json::Value,
}

impl From<StatusSnapshot> for ControlMessage {
    fn from(s: StatusSnapshot) -> Self {
        Self::StatusSnapshot {
            schema_version: s.schema_version,
            session_id: s.session_id,
            lease_generation: s.lease_generation,
            sequence: s.sequence,
            updated_at_unix: s.updated_at_unix,
            expires_at_unix: s.expires_at_unix,
            stale: s.stale,
            account_label: s.account_label,
            workspace_label: s.workspace_label,
            platform: s.platform,
            account_type: s.account_type,
            auth_mode: s.auth_mode,
            payload_json: s.payload_json,
        }
    }
}

/// Typed payload for delivering a read-only file into the session's guest inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxDeliver {
    pub session_id: String,
    pub file_id: String,
    pub filename: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub mime: String,
    pub data_b64: String,
}

impl InboxDeliver {
    /// Constructs a verified `InboxDeliver` directly from raw bytes.
    pub fn from_bytes(
        session_id: impl Into<String>,
        file_id: impl Into<String>,
        filename: impl Into<String>,
        mime: impl Into<String>,
        raw_bytes: &[u8],
    ) -> Self {
        Self {
            session_id: session_id.into(),
            file_id: file_id.into(),
            filename: filename.into(),
            sha256_hex: sha256_bytes_hex(raw_bytes),
            size_bytes: raw_bytes.len() as u64,
            mime: mime.into(),
            data_b64: BASE64.encode(raw_bytes),
        }
    }
}

impl From<InboxDeliver> for ControlMessage {
    fn from(item: InboxDeliver) -> Self {
        Self::InboxDeliver {
            session_id: item.session_id,
            file_id: item.file_id,
            filename: item.filename,
            sha256_hex: item.sha256_hex,
            size_bytes: item.size_bytes,
            mime: item.mime,
            data_b64: item.data_b64,
        }
    }
}

/// Combined transport + multiplexer activity metrics snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GuestTransportMetrics {
    pub mux: MuxMetrics,
    pub control_sent: u64,
    pub control_received: u64,
    pub status_pushed: u64,
    pub inbox_delivered: u64,
}

type ControlEventResult = Result<ControlEnvelope, String>;

struct ControlDemuxState {
    session_subscribers: HashMap<String, mpsc::UnboundedSender<ControlEventResult>>,
    correlation_to_session: HashMap<u64, String>,
    unscoped_tx: Option<mpsc::UnboundedSender<ControlEventResult>>,
    eof: bool,
    terminal_error: Option<String>,
    reader_started: bool,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

struct GatewayRouteEntry {
    target: SocketAddr,
    cancel_rx: watch::Receiver<bool>,
}

struct GatewayDispatcherState {
    routes: HashMap<String, GatewayRouteEntry>,
    acceptor_started: bool,
    acceptor_task: Option<tokio::task::JoinHandle<()>>,
}

/// RAII guard unregistering a session's host-side [`ChannelKind::Gateway`] reverse
/// proxy route and cancelling any in-flight proxy streams for that session on drop.
pub struct GatewayRouteGuard {
    session_id: String,
    transport: GuestTransport,
    cancel_tx: Option<watch::Sender<bool>>,
}

impl Drop for GatewayRouteGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(true);
        }
        if let Ok(mut state) = self.transport.gateway_dispatcher.lock() {
            state.routes.remove(&self.session_id);
        }
    }
}

#[derive(Deserialize)]
struct GatewayStreamBind {
    session_id: String,
}

const MAX_GATEWAY_STREAM_BIND_BYTES: usize = 4096;
const GATEWAY_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bidirectionally relays one already-bound [`ChannelKind::Gateway`] [`MuxStream`]
/// to a host loopback TCP server (`CageShim`), preserving HTTP/1.1 keep-alive and
/// SSE half-close semantics without truncation.
pub async fn pump_gateway_mux_stream_to_tcp(
    stream: MuxStream,
    target: SocketAddr,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let connect_fut = tokio::time::timeout(
        GATEWAY_TCP_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(target),
    );
    let tcp = tokio::select! {
        res = connect_fut => match res {
            Ok(Ok(tcp)) => tcp,
            _ => {
                let _ = stream.cancel().await;
                return;
            }
        },
        _ = wait_cancelled(&mut cancel_rx) => {
            let _ = stream.cancel().await;
            return;
        }
    };
    let _ = tcp.set_nodelay(true);

    let (mux_rd, mux_wr) = stream.split();
    let (mut tcp_rd, mut tcp_wr) = tcp.into_split();

    let mux_to_tcp = async move {
        while let Ok(Some(chunk)) = mux_rd.recv().await {
            if chunk.is_empty() {
                continue;
            }
            if tcp_wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = tcp_wr.shutdown().await;
    };

    let tcp_to_mux = async move {
        let mut buf = vec![0u8; 32 * 1024];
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

    tokio::select! {
        _ = async { tokio::join!(mux_to_tcp, tcp_to_mux) } => {}
        _ = wait_cancelled(&mut cancel_rx) => {}
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() || *rx.borrow() {
            return;
        }
    }
}

/// Extracts the target `session_id` from any session-scoped [`ControlMessage`].
pub fn control_message_session_id(msg: &ControlMessage) -> Option<&str> {
    msg.session_id()
}

/// Per-session control event subscription backed by [`GuestTransport`]'s
/// single control-stream demultiplexer.
///
/// Guarantees that concurrent sessions sharing one Micro-VM NEVER consume or
/// drop each other's control messages, and automatically unregisters on drop.
pub struct SessionControlSubscription {
    session_id: String,
    transport: GuestTransport,
    rx: mpsc::UnboundedReceiver<ControlEventResult>,
}

impl SessionControlSubscription {
    /// Returns the `session_id` bound to this subscription.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Sends a control message correlated to this session so even unscoped
    /// [`ControlMessage::Error`] replies carrying the matching envelope `id`
    /// are routed exclusively to this subscription.
    pub async fn send_control(&self, msg: ControlMessage) -> Result<u64, VmError> {
        let id = self.transport.next_correlation_id();
        {
            let mut state = self
                .transport
                .demux
                .lock()
                .expect("control demux lock poisoned");
            state
                .correlation_to_session
                .insert(id, self.session_id.clone());
        }
        let envelope = ControlEnvelope::new(id, msg);
        if let Err(err) = self.transport.send_control_envelope(&envelope).await {
            self.transport
                .demux
                .lock()
                .expect("control demux lock poisoned")
                .correlation_to_session
                .remove(&id);
            return Err(err);
        }
        Ok(id)
    }

    /// Receives the next control envelope addressed to this session.
    ///
    /// Returns `Ok(None)` when the underlying control stream reaches EOF.
    pub async fn recv(&mut self) -> Result<Option<ControlEnvelope>, VmError> {
        match self.rx.recv().await {
            Some(Ok(env)) => Ok(Some(env)),
            Some(Err(err_msg)) => Err(VmError::Backend {
                backend: "transport",
                message: format!("control stream read error: {err_msg}"),
            }),
            None => Ok(None),
        }
    }
}

impl Drop for SessionControlSubscription {
    fn drop(&mut self) {
        let mut state = self
            .transport
            .demux
            .lock()
            .expect("control demux lock poisoned");
        state.session_subscribers.remove(&self.session_id);
        state
            .correlation_to_session
            .retain(|_, sid| sid != &self.session_id);
    }
}

/// Structured terminal outcome when waiting on graceful guest shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownWaitError {
    /// Shared VM hub refused shutdown (`E_VM_BUSY`) because sibling clients are
    /// actively connected; callers MUST NOT escalate to `force_kill`.
    VmBusy(String),
    /// Guest refused shutdown (`E_SHUTDOWN_REFUSED_UNPRESERVED_DATA` /
    /// `E_PHANTOM_RECOVERY_FAILED`) to protect unpreserved volatile session data.
    UnpreservedData(String),
    /// Transport closed, errored, or timed out before affirmative `__shutdown_ready__`.
    Unconfirmed(String),
}

impl std::fmt::Display for ShutdownWaitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VmBusy(reason) | Self::UnpreservedData(reason) | Self::Unconfirmed(reason) => {
                f.write_str(reason)
            }
        }
    }
}

/// Ergonomic host<->guest Micro-VM multiplexed transport over [`StreamMux`].
///
/// Reuses one dedicated stream per typed push/control channel (`Control`,
/// `StatusPush`, `InboxPush`) while allowing callers to open and accept
/// arbitrary auxiliary channels (`Pty`, `Exec`, `NetFrame`, `Gateway`,
/// `WorkstationStream`, `SessionSync`, `HostAuth`).
#[derive(Clone)]
pub struct GuestTransport {
    mux: Arc<StreamMux>,
    next_id: Arc<AtomicU64>,
    control_stream: Arc<AsyncMutex<Option<Arc<MuxStream>>>>,
    status_stream: Arc<AsyncMutex<Option<Arc<MuxStream>>>>,
    inbox_stream: Arc<AsyncMutex<Option<Arc<MuxStream>>>>,
    demux: Arc<StdMutex<ControlDemuxState>>,
    eof_notify: Arc<Notify>,
    shutdown_refused_reason: Arc<StdMutex<Option<String>>>,
    shutdown_busy_reason: Arc<StdMutex<Option<String>>>,
    shutdown_refused_notify: Arc<Notify>,
    shutdown_confirmed_ready: Arc<AtomicBool>,
    shutdown_confirmed_notify: Arc<Notify>,
    unresolved_projection_sessions: Arc<StdMutex<HashSet<String>>>,
    guest_capabilities: Arc<StdMutex<Option<Vec<String>>>>,
    /// Whether any intermediate VM-host relay hub (`berth-vmhost` / `unix_vmhost`)
    /// preserves `WorkflowAssetSync.truncated`. Defaults to `true` for direct
    /// transports (no relay hub); set explicitly by relay backends based on
    /// daemon feature probes so legacy `87434fb` relays that strip `truncated`
    /// never cause modern guests to prune previously managed workflow assets!
    relay_supports_workflow_sync_truncated: Arc<AtomicBool>,
    /// Whether the exact HCS VM-host relay connection bound to this transport
    /// affirmatively advertised `runtime_bound_shutdown` in `StreamReady` (R9 P1-05).
    /// Defaults to `true` for direct / non-HCS transports; set explicitly by
    /// `HcsBackend::open_transport` from `StreamReady.features`.
    relay_supports_runtime_bound_shutdown: Arc<AtomicBool>,
    gateway_dispatcher: Arc<StdMutex<GatewayDispatcherState>>,
    unscoped_rx: Arc<AsyncMutex<mpsc::UnboundedReceiver<ControlEventResult>>>,
    control_sent: Arc<AtomicU64>,
    control_received: Arc<AtomicU64>,
    status_pushed: Arc<AtomicU64>,
    inbox_delivered: Arc<AtomicU64>,
}

impl GuestTransport {
    /// Wraps an already-running [`StreamMux`].
    pub fn new(mux: StreamMux) -> Self {
        let (unscoped_tx, unscoped_rx) = mpsc::unbounded_channel();
        Self {
            mux: Arc::new(mux),
            next_id: Arc::new(AtomicU64::new(1)),
            control_stream: Arc::new(AsyncMutex::new(None)),
            status_stream: Arc::new(AsyncMutex::new(None)),
            inbox_stream: Arc::new(AsyncMutex::new(None)),
            demux: Arc::new(StdMutex::new(ControlDemuxState {
                session_subscribers: HashMap::new(),
                correlation_to_session: HashMap::new(),
                unscoped_tx: Some(unscoped_tx),
                eof: false,
                terminal_error: None,
                reader_started: false,
                reader_task: None,
            })),
            eof_notify: Arc::new(Notify::new()),
            shutdown_refused_reason: Arc::new(StdMutex::new(None)),
            shutdown_busy_reason: Arc::new(StdMutex::new(None)),
            shutdown_refused_notify: Arc::new(Notify::new()),
            shutdown_confirmed_ready: Arc::new(AtomicBool::new(false)),
            shutdown_confirmed_notify: Arc::new(Notify::new()),
            unresolved_projection_sessions: Arc::new(StdMutex::new(HashSet::new())),
            guest_capabilities: Arc::new(StdMutex::new(None)),
            relay_supports_workflow_sync_truncated: Arc::new(AtomicBool::new(true)),
            relay_supports_runtime_bound_shutdown: Arc::new(AtomicBool::new(true)),
            gateway_dispatcher: Arc::new(StdMutex::new(GatewayDispatcherState {
                routes: HashMap::new(),
                acceptor_started: false,
                acceptor_task: None,
            })),
            unscoped_rx: Arc::new(AsyncMutex::new(unscoped_rx)),
            control_sent: Arc::new(AtomicU64::new(0)),
            control_received: Arc::new(AtomicU64::new(0)),
            status_pushed: Arc::new(AtomicU64::new(0)),
            inbox_delivered: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Creates an in-memory client/server `GuestTransport` pair backed by
    /// `tokio::io::duplex` (useful for tests and `FakeVmBackend`).
    pub fn duplex_pair(buffer_bytes: usize) -> Result<(Self, Self), VmError> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(VmError::Backend {
                backend: "transport",
                message: "tokio runtime is required to create GuestTransport".into(),
            });
        }
        let cap = buffer_bytes.max(16 * 1024);
        let (client_io, server_io) = tokio::io::duplex(cap);
        let client = Self::new(StreamMux::with_config(client_io, MuxConfig::client()));
        let server = Self::new(StreamMux::with_config(server_io, MuxConfig::server()));
        Ok((client, server))
    }

    /// Returns a reference to the underlying [`StreamMux`].
    pub fn mux(&self) -> &Arc<StreamMux> {
        &self.mux
    }

    /// Allocates the next monotonic correlation ID for a [`ControlEnvelope`].
    pub fn next_correlation_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns capabilities advertised by `berth-guestd` in `HelloAck`, or an
    /// empty list if no `HelloAck` has been observed on this transport yet.
    pub fn guest_capabilities(&self) -> Vec<String> {
        self.guest_capabilities
            .lock()
            .expect("guest_capabilities lock poisoned")
            .clone()
            .unwrap_or_default()
    }

    /// Returns `true` if `berth-guestd` advertised `cap` in `HelloAck`.
    pub fn has_capability(&self, cap: &str) -> bool {
        self.guest_capabilities
            .lock()
            .expect("guest_capabilities lock poisoned")
            .as_ref()
            .is_some_and(|caps| caps.iter().any(|c| c == cap))
    }

    /// Returns `true` once a `HelloAck` capability list has been recorded on
    /// this transport.
    pub fn capabilities_known(&self) -> bool {
        self.guest_capabilities
            .lock()
            .expect("guest_capabilities lock poisoned")
            .is_some()
    }

    /// Explicitly records guest capabilities (used by handshake callers & tests).
    pub fn set_guest_capabilities(&self, capabilities: Vec<String>) {
        *self
            .guest_capabilities
            .lock()
            .expect("guest_capabilities lock poisoned") = Some(capabilities);
    }

    /// Records whether the intermediate VM-host relay preserves
    /// `ControlMessage::WorkflowAssetSync.truncated` end-to-end.
    pub fn set_relay_supports_workflow_sync_truncated(&self, supported: bool) {
        self.relay_supports_workflow_sync_truncated
            .store(supported, Ordering::Release);
    }

    /// Returns `true` ONLY when BOTH `berth-guestd` advertised
    /// `workflow-sync-truncated` AND any intermediate VM-host relay affirmatively
    /// preserves `WorkflowAssetSync.truncated` end-to-end (R8 P1-03).
    pub fn supports_workflow_sync_truncated(&self) -> bool {
        self.has_capability("workflow-sync-truncated")
            && self
                .relay_supports_workflow_sync_truncated
                .load(Ordering::Acquire)
    }

    /// Records whether the exact HCS relay connection bound to this transport
    /// advertised `runtime_bound_shutdown` in its `StreamReady` frame (R9 P1-05).
    pub fn set_relay_supports_runtime_bound_shutdown(&self, supported: bool) {
        self.relay_supports_runtime_bound_shutdown
            .store(supported, Ordering::Release);
    }

    /// Returns `true` when this transport's bound relay supports identity-bound
    /// shutdown (always `true` for direct transports; bound to `StreamReady` on HCS).
    pub fn supports_runtime_bound_shutdown(&self) -> bool {
        self.relay_supports_runtime_bound_shutdown
            .load(Ordering::Acquire)
    }

    /// Returns the guest-reported refusal reason if unpreserved session data
    /// remains in volatile guest tmpfs and blocks VM termination.
    pub fn unpreserved_data_refusal(&self) -> Option<String> {
        self.shutdown_refused_reason
            .lock()
            .expect("shutdown_refused_reason lock poisoned")
            .clone()
    }

    /// Records an unpreserved-data shutdown refusal reason and wakes any
    /// shutdown waiter immediately.
    pub fn record_unpreserved_data_refusal(&self, reason: String) {
        *self
            .shutdown_refused_reason
            .lock()
            .expect("shutdown_refused_reason lock poisoned") = Some(reason);
        self.shutdown_refused_notify.notify_waiters();
    }

    /// Clears the unpreserved-data shutdown refusal flag once host-side
    /// emergency recovery has durably persisted and ACKed all pending files.
    pub fn clear_unpreserved_data_refusal(&self) {
        *self
            .shutdown_refused_reason
            .lock()
            .expect("shutdown_refused_reason lock poisoned") = None;
    }

    /// Returns the hub-reported busy refusal reason (`E_VM_BUSY`) when sibling
    /// clients are still connected to the shared Micro-VM.
    pub fn shutdown_busy_refusal(&self) -> Option<String> {
        self.shutdown_busy_reason
            .lock()
            .expect("shutdown_busy_reason lock poisoned")
            .clone()
    }

    /// Clears a previously recorded `E_VM_BUSY` refusal before retrying shutdown.
    pub fn clear_shutdown_busy_refusal(&self) {
        *self
            .shutdown_busy_reason
            .lock()
            .expect("shutdown_busy_reason lock poisoned") = None;
    }

    /// Registers `session_id` as having an active, unresolved
    /// `session-projection-v1` lifecycle on this shared VM transport.
    pub fn mark_projection_unresolved(&self, session_id: impl Into<String>) {
        self.unresolved_projection_sessions
            .lock()
            .expect("unresolved_projection_sessions lock poisoned")
            .insert(session_id.into());
    }

    /// Marks `session_id`'s projection lifecycle cleanly drained. VM-wide
    /// readiness becomes clean ONLY once EVERY concurrent session on this
    /// transport has resolved!
    pub fn mark_projection_resolved(&self, session_id: &str) {
        self.unresolved_projection_sessions
            .lock()
            .expect("unresolved_projection_sessions lock poisoned")
            .remove(session_id);
    }

    /// Returns `true` while one or more `session-projection-v1` sessions on
    /// this transport have not yet confirmed `SessionProjectionDrained`.
    pub fn projection_unresolved(&self) -> bool {
        !self
            .unresolved_projection_sessions
            .lock()
            .expect("unresolved_projection_sessions lock poisoned")
            .is_empty()
    }

    /// Returns `true` once the guest has affirmatively confirmed safe shutdown
    /// readiness (`SessionProjectionDrained { session_id: "__shutdown_ready__" }`).
    pub fn shutdown_confirmed_ready(&self) -> bool {
        self.shutdown_confirmed_ready.load(Ordering::SeqCst)
    }

    /// Binds an already-accepted [`ChannelKind::Control`] stream (typically used
    /// on the guest/server side after calling [`accept_channel`](Self::accept_channel)).
    pub async fn attach_control_stream(&self, stream: MuxStream) -> Result<(), VmError> {
        if stream.channel() != ChannelKind::Control {
            return Err(VmError::InvalidConfig(format!(
                "expected Control channel stream, got {:?}",
                stream.channel()
            )));
        }
        {
            let mut guard = self.control_stream.lock().await;
            *guard = Some(Arc::new(stream));
        }
        let (new_tx, new_rx) = mpsc::unbounded_channel();
        {
            let mut rx_guard = self.unscoped_rx.lock().await;
            *rx_guard = new_rx;
        }
        {
            let mut state = self.demux.lock().expect("control demux lock poisoned");
            if let Some(task) = state.reader_task.take() {
                task.abort();
            }
            state.reader_started = false;
            state.eof = false;
            state.terminal_error = None;
            state.unscoped_tx = Some(new_tx);
        }
        Ok(())
    }

    async fn ensure_cached_stream(
        &self,
        slot: &AsyncMutex<Option<Arc<MuxStream>>>,
        kind: ChannelKind,
    ) -> Result<Arc<MuxStream>, VmError> {
        let mut guard = slot.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let stream = Arc::new(self.mux.open_stream(kind).await?);
        *guard = Some(Arc::clone(&stream));
        Ok(stream)
    }

    async fn ensure_control_demux_started(&self) -> Result<(), VmError> {
        let stream = self
            .ensure_cached_stream(&self.control_stream, ChannelKind::Control)
            .await?;

        let mut state = self.demux.lock().expect("control demux lock poisoned");
        if state.reader_started || state.eof || state.terminal_error.is_some() {
            return Ok(());
        }
        state.reader_started = true;

        let demux = Arc::clone(&self.demux);
        let eof_notify = Arc::clone(&self.eof_notify);
        let shutdown_refused_reason = Arc::clone(&self.shutdown_refused_reason);
        let shutdown_busy_reason = Arc::clone(&self.shutdown_busy_reason);
        let shutdown_refused_notify = Arc::clone(&self.shutdown_refused_notify);
        let shutdown_confirmed_ready = Arc::clone(&self.shutdown_confirmed_ready);
        let shutdown_confirmed_notify = Arc::clone(&self.shutdown_confirmed_notify);
        let guest_capabilities = Arc::clone(&self.guest_capabilities);
        let control_received = Arc::clone(&self.control_received);
        let task = tokio::spawn(async move {
            loop {
                match stream.recv_control().await {
                    Ok(Some(env)) => {
                        control_received.fetch_add(1, Ordering::Relaxed);
                        if let ControlMessage::HelloAck {
                            ref capabilities, ..
                        } = env.payload
                        {
                            *guest_capabilities
                                .lock()
                                .expect("guest_capabilities lock poisoned") =
                                Some(capabilities.clone());
                        } else if let ControlMessage::SessionProjectionDrained {
                            ref session_id,
                            ..
                        } = env.payload
                            && session_id == "__shutdown_ready__"
                        {
                            shutdown_confirmed_ready.store(true, Ordering::SeqCst);
                            shutdown_confirmed_notify.notify_waiters();
                        } else if let ControlMessage::Error {
                            ref code,
                            ref message,
                        } = env.payload
                            && (code == "E_PHANTOM_RECOVERY_FAILED"
                                || code == "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA")
                        {
                            *shutdown_refused_reason
                                .lock()
                                .expect("shutdown_refused_reason lock poisoned") =
                                Some(format!("{code}: {message}"));
                            shutdown_refused_notify.notify_waiters();
                        } else if let ControlMessage::Error {
                            ref code,
                            ref message,
                        } = env.payload
                            && code == "E_VM_BUSY"
                        {
                            *shutdown_busy_reason
                                .lock()
                                .expect("shutdown_busy_reason lock poisoned") =
                                Some(format!("{code}: {message}"));
                            shutdown_refused_notify.notify_waiters();
                        }
                        let mut st = demux.lock().expect("control demux lock poisoned");
                        let sid_from_msg =
                            control_message_session_id(&env.payload).map(str::to_string);
                        let sid_from_corr = st.correlation_to_session.remove(&env.id);
                        let target_sid = sid_from_msg.or(sid_from_corr);

                        let mut delivered = false;
                        if let Some(ref sid) = target_sid
                            && let Some(tx) = st.session_subscribers.get(sid)
                        {
                            let _ = tx.send(Ok(env.clone()));
                            delivered = true;
                        }
                        if !delivered && let Some(ref tx) = st.unscoped_tx {
                            let _ = tx.send(Ok(env));
                        }
                    }
                    Ok(None) => {
                        let mut st = demux.lock().expect("control demux lock poisoned");
                        st.eof = true;
                        st.session_subscribers.clear();
                        st.correlation_to_session.clear();
                        st.unscoped_tx = None;
                        eof_notify.notify_waiters();
                        break;
                    }
                    Err(err) => {
                        let err_msg = err.to_string();
                        let mut st = demux.lock().expect("control demux lock poisoned");
                        st.terminal_error = Some(err_msg.clone());
                        for tx in st.session_subscribers.values() {
                            let _ = tx.send(Err(err_msg.clone()));
                        }
                        if let Some(ref tx) = st.unscoped_tx {
                            let _ = tx.send(Err(err_msg));
                        }
                        st.session_subscribers.clear();
                        st.correlation_to_session.clear();
                        st.unscoped_tx = None;
                        eof_notify.notify_waiters();
                        break;
                    }
                }
            }
        });
        state.reader_task = Some(task);
        Ok(())
    }

    /// Subscribes to all inbound control events targeting `session_id` (plus any
    /// correlated [`ControlMessage::Error`] replies sent via the subscription).
    ///
    /// Call this BEFORE sending `ControlMessage::StartSession` so no events can
    /// race ahead of subscription registration.
    pub async fn subscribe_session_control(
        &self,
        session_id: impl Into<String>,
    ) -> Result<SessionControlSubscription, VmError> {
        let session_id = session_id.into();
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut state = self.demux.lock().expect("control demux lock poisoned");
            if let Some(ref err_msg) = state.terminal_error {
                let _ = tx.send(Err(err_msg.clone()));
            } else if !state.eof {
                state.session_subscribers.insert(session_id.clone(), tx);
            }
        }
        if let Err(err) = self.ensure_control_demux_started().await {
            self.demux
                .lock()
                .expect("control demux lock poisoned")
                .session_subscribers
                .remove(&session_id);
            return Err(err);
        }
        Ok(SessionControlSubscription {
            session_id,
            transport: self.clone(),
            rx,
        })
    }

    /// Sends a typed [`ControlMessage`] over the `Control` channel and returns
    /// its assigned correlation ID.
    pub async fn send_control(&self, msg: ControlMessage) -> Result<u64, VmError> {
        let id = self.next_correlation_id();
        let envelope = ControlEnvelope::new(id, msg);
        self.send_control_envelope(&envelope).await?;
        Ok(id)
    }

    /// Sends an explicit [`ControlEnvelope`] over the `Control` channel.
    pub async fn send_control_envelope(&self, envelope: &ControlEnvelope) -> Result<(), VmError> {
        let stream = self
            .ensure_cached_stream(&self.control_stream, ChannelKind::Control)
            .await?;
        stream.send_control(envelope).await?;
        self.control_sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Receives the next unscoped (or unsubscribed) [`ControlEnvelope`] from the
    /// `Control` channel.
    ///
    /// Returns `Ok(None)` upon clean remote `FIN`.
    pub async fn recv_control(&self) -> Result<Option<ControlEnvelope>, VmError> {
        self.ensure_control_demux_started().await?;
        let mut rx = self.unscoped_rx.lock().await;
        match rx.recv().await {
            Some(Ok(env)) => Ok(Some(env)),
            Some(Err(err_msg)) => Err(VmError::Backend {
                backend: "transport",
                message: format!("control stream read error: {err_msg}"),
            }),
            None => Ok(None),
        }
    }

    /// Opens a fresh bidirectional stream for the requested [`ChannelKind`].
    pub async fn open_channel(&self, kind: ChannelKind) -> Result<MuxStream, VmError> {
        Ok(self.mux.open_stream(kind).await?)
    }

    /// Accepts the next inbound stream opened by the remote peer.
    pub async fn accept_channel(&self) -> Option<MuxStream> {
        self.mux.accept_stream().await
    }

    /// Registers a host-side [`ChannelKind::Gateway`] reverse proxy target for
    /// `session_id` on this shared transport.
    ///
    /// Lazily spawns a single per-transport acceptor loop so concurrent sessions
    /// sharing one Micro-VM never contend on [`accept_channel`](Self::accept_channel).
    /// Inbound `ChannelKind::Gateway` streams must send a `{"session_id":"..."}`
    /// frame first; unknown or malformed bindings are cancelled fail-closed.
    pub fn register_gateway_route(
        &self,
        session_id: impl Into<String>,
        target: SocketAddr,
    ) -> GatewayRouteGuard {
        let session_id = session_id.into();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let mut state = self
            .gateway_dispatcher
            .lock()
            .expect("gateway dispatcher lock poisoned");
        state
            .routes
            .insert(session_id.clone(), GatewayRouteEntry { target, cancel_rx });

        if !state.acceptor_started && !self.is_closed() {
            state.acceptor_started = true;
            let mux = Arc::clone(&self.mux);
            let dispatcher = Arc::clone(&self.gateway_dispatcher);
            let task = tokio::spawn(async move {
                while let Some(stream) = mux.accept_stream().await {
                    if stream.channel() != ChannelKind::Gateway {
                        let _ = stream.cancel().await;
                        continue;
                    }
                    let dispatcher_for_stream = Arc::clone(&dispatcher);
                    tokio::spawn(async move {
                        let Ok(Some(first)) =
                            tokio::time::timeout(Duration::from_secs(5), stream.recv())
                                .await
                                .unwrap_or(Ok(None))
                        else {
                            let _ = stream.cancel().await;
                            return;
                        };
                        if first.len() > MAX_GATEWAY_STREAM_BIND_BYTES {
                            let _ = stream.cancel().await;
                            return;
                        }
                        let Ok(bind) = serde_json::from_slice::<GatewayStreamBind>(&first) else {
                            let _ = stream.cancel().await;
                            return;
                        };
                        let route = {
                            let st = dispatcher_for_stream
                                .lock()
                                .expect("gateway dispatcher lock poisoned");
                            st.routes
                                .get(&bind.session_id)
                                .map(|entry| (entry.target, entry.cancel_rx.clone()))
                        };
                        let Some((target, cancel_rx)) = route else {
                            let _ = stream.cancel().await;
                            return;
                        };
                        pump_gateway_mux_stream_to_tcp(stream, target, cancel_rx).await;
                    });
                }
            });
            state.acceptor_task = Some(task);
        }

        GatewayRouteGuard {
            session_id,
            transport: self.clone(),
            cancel_tx: Some(cancel_tx),
        }
    }

    /// Pushes a [`StatusSnapshot`] over the high-priority [`ChannelKind::StatusPush`] channel.
    pub async fn push_status(&self, snapshot: StatusSnapshot) -> Result<u64, VmError> {
        let id = self.next_correlation_id();
        let envelope = ControlEnvelope::new(id, ControlMessage::from(snapshot));
        let stream = self
            .ensure_cached_stream(&self.status_stream, ChannelKind::StatusPush)
            .await?;
        stream.send_control(&envelope).await?;
        self.status_pushed.fetch_add(1, Ordering::Relaxed);
        Ok(id)
    }

    /// Delivers a verified file payload over the [`ChannelKind::InboxPush`] channel.
    pub async fn deliver_inbox(&self, item: InboxDeliver) -> Result<u64, VmError> {
        let id = self.next_correlation_id();
        let envelope = ControlEnvelope::new(id, ControlMessage::from(item));
        let stream = self
            .ensure_cached_stream(&self.inbox_stream, ChannelKind::InboxPush)
            .await?;
        stream.send_control(&envelope).await?;
        self.inbox_delivered.fetch_add(1, Ordering::Relaxed);
        Ok(id)
    }

    /// Delivers a verified file payload over [`ChannelKind::InboxPush`] and awaits
    /// the guest's correlated [`ControlMessage::InboxDeliverAck`] before returning
    /// so subsequent `Exec` startup never races attachment materialization.
    pub async fn deliver_inbox_confirmed(&self, item: InboxDeliver) -> Result<String, VmError> {
        let filename = item.filename.clone();
        let id = self.next_correlation_id();
        let envelope = ControlEnvelope::new(id, ControlMessage::from(item));
        let stream = self
            .ensure_cached_stream(&self.inbox_stream, ChannelKind::InboxPush)
            .await?;
        stream.send_control(&envelope).await?;
        self.inbox_delivered.fetch_add(1, Ordering::Relaxed);

        let ack_env = tokio::time::timeout(Duration::from_secs(5), stream.recv_control())
            .await
            .map_err(|_| {
                VmError::Timeout(format!(
                    "timed out waiting for guest InboxDeliverAck for '{filename}'"
                ))
            })?
            .map_err(|e| VmError::Backend {
                backend: "transport",
                message: format!("failed reading InboxDeliverAck for '{filename}': {e}"),
            })?
            .ok_or_else(|| VmError::Backend {
                backend: "transport",
                message: format!("InboxPush stream closed before InboxDeliverAck for '{filename}'"),
            })?;

        match ack_env.payload {
            ControlMessage::InboxDeliverAck {
                ok: true,
                guest_path,
                ..
            } => Ok(guest_path),
            ControlMessage::InboxDeliverAck {
                ok: false, error, ..
            } => Err(VmError::Exec(format!(
                "guest rejected inbox attachment '{filename}': {}",
                error.unwrap_or_else(|| "unknown error".to_string())
            ))),
            ControlMessage::Error { code, message } => Err(VmError::Exec(format!(
                "guest inbox delivery error for '{filename}' ({code}): {message}"
            ))),
            other => Err(VmError::Backend {
                backend: "transport",
                message: format!("unexpected reply on InboxPush for '{filename}': {other:?}"),
            }),
        }
    }

    /// Sends a multiplexer heartbeat frame and awaits the remote echo payload.
    pub async fn heartbeat(&self, payload: impl Into<Bytes>) -> Result<Bytes, VmError> {
        Ok(self.mux.send_heartbeat(payload).await?)
    }

    /// Gracefully drains pending outbound frames and closes the underlying multiplexer.
    pub async fn close(&self) {
        // Drain outbound frames BEFORE dropping cached MuxStream handles so
        // StreamHandle::drop does not cancel and purge in-flight control frames.
        self.mux.close().await;
        {
            let mut state = self.demux.lock().expect("control demux lock poisoned");
            if let Some(task) = state.reader_task.take() {
                task.abort();
            }
            state.eof = true;
            state.session_subscribers.clear();
            state.correlation_to_session.clear();
            state.unscoped_tx = None;
        }
        {
            let mut gw = self
                .gateway_dispatcher
                .lock()
                .expect("gateway dispatcher lock poisoned");
            if let Some(task) = gw.acceptor_task.take() {
                task.abort();
            }
            gw.acceptor_started = false;
            gw.routes.clear();
        }
        {
            let mut guard = self.control_stream.lock().await;
            *guard = None;
        }
        {
            let mut guard = self.status_stream.lock().await;
            *guard = None;
        }
        {
            let mut guard = self.inbox_stream.lock().await;
            *guard = None;
        }
    }

    /// Waits up to `timeout` for EXPLICIT affirmative guest confirmation that
    /// safe shutdown is ready (`__shutdown_ready__`), returning a typed
    /// [`ShutdownWaitError`] that distinguishes `E_VM_BUSY` from unpreserved
    /// volatile data refusals and unconfirmed disconnects/timeouts.
    pub async fn wait_for_shutdown_confirmed_or_refused_outcome(
        &self,
        timeout: Duration,
    ) -> Result<(), ShutdownWaitError> {
        let _ = self.ensure_control_demux_started().await;
        let check_state = || -> Option<Result<(), ShutdownWaitError>> {
            if let Some(reason) = self.unpreserved_data_refusal() {
                return Some(Err(ShutdownWaitError::UnpreservedData(reason)));
            }
            if let Some(reason) = self.shutdown_busy_refusal() {
                return Some(Err(ShutdownWaitError::VmBusy(reason)));
            }
            if self.shutdown_confirmed_ready() {
                return Some(Ok(()));
            }
            let st = self.demux.lock().expect("control demux lock poisoned");
            // Re-check confirmation and refusals AFTER acquiring demux lock so
            // a buffered `__shutdown_ready__` or `E_VM_BUSY` frame processed
            // right before EOF is NEVER mistaken for a disconnect!
            if let Some(reason) = self.unpreserved_data_refusal() {
                return Some(Err(ShutdownWaitError::UnpreservedData(reason)));
            }
            if let Some(reason) = self.shutdown_busy_refusal() {
                return Some(Err(ShutdownWaitError::VmBusy(reason)));
            }
            if self.shutdown_confirmed_ready() {
                return Some(Ok(()));
            }
            if let Some(ref err) = st.terminal_error {
                return Some(Err(ShutdownWaitError::Unconfirmed(format!(
                    "transport error before guest confirmed safe Shutdown: {err}"
                ))));
            }
            // Wait for the control demuxer to drain all buffered frames and hit
            // `st.eof` rather than reacting early to `self.mux.is_closed()`,
            // unless the demuxer was never started on an already-closed mux!
            if st.eof || (!st.reader_started && self.mux.is_closed()) {
                return Some(Err(ShutdownWaitError::Unconfirmed(
                    "transport disconnected before guest confirmed safe Shutdown".to_string(),
                )));
            }
            None
        };

        if let Some(res) = check_state() {
            return res;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let confirmed = self.shutdown_confirmed_notify.notified();
            let refused = self.shutdown_refused_notify.notified();
            let eof = self.eof_notify.notified();
            if let Some(res) = check_state() {
                return res;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(ShutdownWaitError::Unconfirmed(format!(
                    "timed out after {}ms waiting for guest affirmative Shutdown confirmation",
                    timeout.as_millis()
                )));
            }
            let step = (deadline - now).min(Duration::from_millis(20));
            tokio::select! {
                _ = confirmed => {}
                _ = refused => {}
                _ = eof => {}
                _ = tokio::time::sleep(step) => {}
            }
        }
    }

    /// Waits up to `timeout` for EXPLICIT affirmative guest confirmation that
    /// safe shutdown is ready (`__shutdown_ready__`) while projection recovery
    /// is unresolved.
    ///
    /// Unlike [`Self::wait_for_closed_or_shutdown_refused`], unexpected EOF,
    /// mux closure, terminal transport errors, or timeouts WITHOUT affirmative
    /// confirmation ALL return `Err(...)` so an abrupt disconnect can NEVER be
    /// mistaken for safe shutdown readiness!
    pub async fn wait_for_shutdown_confirmed_or_refused(
        &self,
        timeout: Duration,
    ) -> Result<(), String> {
        self.wait_for_shutdown_confirmed_or_refused_outcome(timeout)
            .await
            .map_err(|e| e.to_string())
    }

    /// Waits up to `timeout` for the guest peer to close the multiplexer or
    /// reach control-stream EOF, returning a typed [`ShutdownWaitError`]
    /// immediately if the hub refused Shutdown with `E_VM_BUSY` or the guest
    /// refused Shutdown due to unpreserved volatile session data.
    pub async fn wait_for_closed_or_shutdown_refused_outcome(
        &self,
        timeout: Duration,
    ) -> Result<bool, ShutdownWaitError> {
        let _ = self.ensure_control_demux_started().await;
        let check_state = || -> Option<Result<bool, ShutdownWaitError>> {
            if let Some(reason) = self.unpreserved_data_refusal() {
                return Some(Err(ShutdownWaitError::UnpreservedData(reason)));
            }
            if let Some(reason) = self.shutdown_busy_refusal() {
                return Some(Err(ShutdownWaitError::VmBusy(reason)));
            }
            let st = self.demux.lock().expect("control demux lock poisoned");
            // Re-check refusals AFTER acquiring `demux` lock and wait for the control
            // demuxer to drain all buffered frames to `st.eof` (rather than reacting
            // early to `self.mux.is_closed()`) so a buffered `E_VM_BUSY` or unpreserved-
            // data refusal right before EOF can NEVER be mistaken for clean closure!
            if let Some(reason) = self.unpreserved_data_refusal() {
                return Some(Err(ShutdownWaitError::UnpreservedData(reason)));
            }
            if let Some(reason) = self.shutdown_busy_refusal() {
                return Some(Err(ShutdownWaitError::VmBusy(reason)));
            }
            if st.eof || st.terminal_error.is_some() || (!st.reader_started && self.mux.is_closed())
            {
                return Some(Ok(true));
            }
            None
        };
        if let Some(res) = check_state() {
            return res;
        }
        if timeout.is_zero() {
            return Ok(false);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let eof_notified = self.eof_notify.notified();
            let refused_notified = self.shutdown_refused_notify.notified();
            tokio::pin!(eof_notified);
            tokio::pin!(refused_notified);
            eof_notified.as_mut().enable();
            refused_notified.as_mut().enable();
            if let Some(res) = check_state() {
                return res;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let step = (deadline - now).min(Duration::from_millis(20));
            tokio::select! {
                _ = refused_notified => {}
                _ = eof_notified => {}
                _ = tokio::time::sleep(step) => {}
            }
        }
    }

    /// Waits up to `timeout` for the guest peer to close the multiplexer or
    /// reach control-stream EOF, returning `Err(reason)` immediately if the
    /// hub or guest refused Shutdown.
    pub async fn wait_for_closed_or_shutdown_refused(
        &self,
        timeout: Duration,
    ) -> Result<bool, String> {
        self.wait_for_closed_or_shutdown_refused_outcome(timeout)
            .await
            .map_err(|e| e.to_string())
    }

    /// Waits up to `timeout` for the guest peer to close the multiplexer or
    /// reach control-stream EOF (used after sending `ControlMessage::Shutdown`
    /// so the guest can finish draining, syncing, and unmounting `/home/dev`).
    pub async fn wait_for_closed(&self, timeout: Duration) -> bool {
        self.wait_for_closed_or_shutdown_refused(timeout)
            .await
            .unwrap_or(false)
    }

    /// Returns `true` if the underlying multiplexer is closed or closing.
    pub fn is_closed(&self) -> bool {
        self.mux.is_closed()
    }

    /// Returns a point-in-time snapshot of transport + multiplexer metrics.
    pub fn metrics(&self) -> GuestTransportMetrics {
        GuestTransportMetrics {
            mux: self.mux.metrics(),
            control_sent: self.control_sent.load(Ordering::Relaxed),
            control_received: self.control_received.load(Ordering::Relaxed),
            status_pushed: self.status_pushed.load(Ordering::Relaxed),
            inbox_delivered: self.inbox_delivered.load(Ordering::Relaxed),
        }
    }
}

impl std::fmt::Debug for GuestTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestTransport")
            .field("closed", &self.is_closed())
            .field("metrics", &self.metrics())
            .finish()
    }
}
