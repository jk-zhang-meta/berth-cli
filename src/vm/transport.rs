//! Ergonomic typed wrapper around [`berth_protocol::StreamMux`] for host<->guest
//! Micro-VM communication, with a session-aware control event demultiplexer.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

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

/// Extracts the target `session_id` from any session-scoped [`ControlMessage`].
pub fn control_message_session_id(msg: &ControlMessage) -> Option<&str> {
    match msg {
        ControlMessage::StartSession { session_id, .. }
        | ControlMessage::SessionStarted { session_id, .. }
        | ControlMessage::PtyResize { session_id, .. }
        | ControlMessage::SessionSignal { session_id, .. }
        | ControlMessage::CancelSession { session_id }
        | ControlMessage::SessionExited { session_id, .. }
        | ControlMessage::MountGrant { session_id, .. }
        | ControlMessage::MountGrantAck { session_id, .. }
        | ControlMessage::RevokeGrant { session_id, .. }
        | ControlMessage::RevokeGrantAck { session_id, .. }
        | ControlMessage::WorkstationBarrier { session_id, .. }
        | ControlMessage::BarrierAck { session_id, .. }
        | ControlMessage::StatusSnapshot { session_id, .. }
        | ControlMessage::InboxDeliver { session_id, .. }
        | ControlMessage::InboxDeliverAck { session_id, .. }
        | ControlMessage::InboxPurge { session_id }
        | ControlMessage::WorkflowAssetSync { session_id, .. } => Some(session_id.as_str()),
        ControlMessage::Hello { .. }
        | ControlMessage::HelloAck { .. }
        | ControlMessage::SessionSyncRequest { .. }
        | ControlMessage::SessionSyncChunk { .. }
        | ControlMessage::SessionSyncAck { .. }
        | ControlMessage::Shutdown { .. }
        | ControlMessage::Error { .. } => None,
    }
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
        let control_received = Arc::clone(&self.control_received);
        let task = tokio::spawn(async move {
            loop {
                match stream.recv_control().await {
                    Ok(Some(env)) => {
                        control_received.fetch_add(1, Ordering::Relaxed);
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
