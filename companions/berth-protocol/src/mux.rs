//! Bounded asynchronous stream multiplexer with anti-starvation priority scheduling.
//!
//! [`StreamMux`] multiplexes up to [`MAX_OPEN_STREAMS`] concurrent full-duplex
//! streams over any `AsyncRead + AsyncWrite` byte transport (vsock, Unix socket,
//! pipe, or `tokio::io::duplex`).
//!
//! # Guarantees
//! - **Strict per-stream flow control**: each stream has a bounded receive
//!   window ([`DEFAULT_STREAM_WINDOW_BYTES`] = 256 KiB). The reader loop never
//!   blocks on a slow consumer; peers that exceed the advertised window are
//!   terminated fail-closed with `RST` and [`ProtocolError::FlowControlViolation`].
//! - **Anti-starvation priority scheduling**: outbound frames are scheduled
//!   across four queues (`Urgent` > `High` > `Normal` > `Bulk`) with per-stream
//!   round-robin inside each tier and chunked bulk writes so `Control`, `Pty`,
//!   and `StatusPush` streams are never starved by saturated `WorkstationStream`
//!   (SFTP) transfers.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::frame::{
    ChannelKind, ChannelPriority, Frame, FrameFlags, MAX_FRAME_PAYLOAD_BYTES, ProtocolError,
    read_frame, write_frame_unflushed,
};
use crate::messages::ControlEnvelope;

/// Default per-stream credit-based receive/send window (256 KiB).
pub const DEFAULT_STREAM_WINDOW_BYTES: usize = 256 * 1024;

/// Default maximum concurrent open streams per multiplexer.
pub const MAX_OPEN_STREAMS: usize = 256;

/// Default maximum wire chunk size for `Bulk` channels so high-priority frames
/// can preempt between chunks without waiting for a full 256 KiB burst.
pub const DEFAULT_BULK_CHUNK_BYTES: usize = 16 * 1024;

/// Maximum consecutive non-Normal frames sent while `Normal` work is waiting
/// before granting `Normal` a guaranteed turn.
const NORMAL_ANTI_STARVATION_QUANTUM: u8 = 4;

/// Maximum consecutive non-Bulk frames sent while `Bulk` work is waiting
/// before granting `Bulk` a guaranteed turn.
const BULK_ANTI_STARVATION_QUANTUM: u8 = 16;

/// Endpoint role determining local stream ID parity (odd vs even).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxRole {
    /// Allocates odd stream IDs (`1, 3, 5, ...`).
    Client,
    /// Allocates even stream IDs (`2, 4, 6, ...`).
    Server,
}

/// Tuning parameters for [`StreamMux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxConfig {
    pub role: MuxRole,
    pub stream_window_bytes: usize,
    pub max_open_streams: usize,
    pub bulk_chunk_bytes: usize,
    pub close_drain_timeout: Duration,
}

impl MuxConfig {
    /// Default configuration for the client side (odd stream IDs).
    #[must_use]
    pub const fn client() -> Self {
        Self {
            role: MuxRole::Client,
            stream_window_bytes: DEFAULT_STREAM_WINDOW_BYTES,
            max_open_streams: MAX_OPEN_STREAMS,
            bulk_chunk_bytes: DEFAULT_BULK_CHUNK_BYTES,
            close_drain_timeout: Duration::from_millis(250),
        }
    }

    /// Default configuration for the server side (even stream IDs).
    #[must_use]
    pub const fn server() -> Self {
        Self {
            role: MuxRole::Server,
            stream_window_bytes: DEFAULT_STREAM_WINDOW_BYTES,
            max_open_streams: MAX_OPEN_STREAMS,
            bulk_chunk_bytes: DEFAULT_BULK_CHUNK_BYTES,
            close_drain_timeout: Duration::from_millis(250),
        }
    }

    fn normalized(mut self) -> Self {
        self.stream_window_bytes = self
            .stream_window_bytes
            .clamp(1024, MAX_FRAME_PAYLOAD_BYTES);
        self.max_open_streams = self.max_open_streams.max(1);
        self.bulk_chunk_bytes = self
            .bulk_chunk_bytes
            .clamp(256, self.stream_window_bytes.min(MAX_FRAME_PAYLOAD_BYTES));
        self
    }
}

/// Point-in-time snapshot of multiplexer activity and memory bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MuxMetrics {
    pub active_streams: usize,
    pub streams_opened_local: u64,
    pub streams_accepted_remote: u64,
    pub streams_closed: u64,
    pub streams_cancelled: u64,
    pub streams_reset: u64,
    pub frames_sent: u64,
    pub frames_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub window_updates_sent: u64,
    pub window_updates_received: u64,
    pub high_priority_frames_sent: u64,
    pub normal_priority_frames_sent: u64,
    pub bulk_priority_frames_sent: u64,
    pub flow_control_violations: u64,
    pub heartbeats_sent: u64,
    pub heartbeats_received: u64,
    pub current_buffered_recv_bytes: usize,
    pub peak_buffered_recv_bytes: usize,
}

#[derive(Default)]
struct MuxCounters {
    active_streams: AtomicUsize,
    streams_opened_local: AtomicU64,
    streams_accepted_remote: AtomicU64,
    streams_closed: AtomicU64,
    streams_cancelled: AtomicU64,
    streams_reset: AtomicU64,
    frames_sent: AtomicU64,
    frames_received: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    window_updates_sent: AtomicU64,
    window_updates_received: AtomicU64,
    high_priority_frames_sent: AtomicU64,
    normal_priority_frames_sent: AtomicU64,
    bulk_priority_frames_sent: AtomicU64,
    flow_control_violations: AtomicU64,
    heartbeats_sent: AtomicU64,
    heartbeats_received: AtomicU64,
    current_buffered_recv_bytes: AtomicUsize,
    peak_buffered_recv_bytes: AtomicUsize,
}

impl MuxCounters {
    fn add_buffered_recv(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let now = self
            .current_buffered_recv_bytes
            .fetch_add(delta, Ordering::Relaxed)
            .saturating_add(delta);
        self.peak_buffered_recv_bytes
            .fetch_max(now, Ordering::Relaxed);
    }

    fn sub_buffered_recv(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        self.current_buffered_recv_bytes
            .fetch_sub(delta, Ordering::Relaxed);
    }

    fn snapshot(&self) -> MuxMetrics {
        MuxMetrics {
            active_streams: self.active_streams.load(Ordering::Relaxed),
            streams_opened_local: self.streams_opened_local.load(Ordering::Relaxed),
            streams_accepted_remote: self.streams_accepted_remote.load(Ordering::Relaxed),
            streams_closed: self.streams_closed.load(Ordering::Relaxed),
            streams_cancelled: self.streams_cancelled.load(Ordering::Relaxed),
            streams_reset: self.streams_reset.load(Ordering::Relaxed),
            frames_sent: self.frames_sent.load(Ordering::Relaxed),
            frames_received: self.frames_received.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            window_updates_sent: self.window_updates_sent.load(Ordering::Relaxed),
            window_updates_received: self.window_updates_received.load(Ordering::Relaxed),
            high_priority_frames_sent: self.high_priority_frames_sent.load(Ordering::Relaxed),
            normal_priority_frames_sent: self.normal_priority_frames_sent.load(Ordering::Relaxed),
            bulk_priority_frames_sent: self.bulk_priority_frames_sent.load(Ordering::Relaxed),
            flow_control_violations: self.flow_control_violations.load(Ordering::Relaxed),
            heartbeats_sent: self.heartbeats_sent.load(Ordering::Relaxed),
            heartbeats_received: self.heartbeats_received.load(Ordering::Relaxed),
            current_buffered_recv_bytes: self.current_buffered_recv_bytes.load(Ordering::Relaxed),
            peak_buffered_recv_bytes: self.peak_buffered_recv_bytes.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundTier {
    Urgent,
    High,
    Normal,
    Bulk,
}

impl From<ChannelPriority> for OutboundTier {
    fn from(value: ChannelPriority) -> Self {
        match value {
            ChannelPriority::High => Self::High,
            ChannelPriority::Normal => Self::Normal,
            ChannelPriority::Bulk => Self::Bulk,
        }
    }
}

#[derive(Default)]
struct TierQueue {
    ready_streams: VecDeque<u32>,
    per_stream: HashMap<u32, VecDeque<Frame>>,
}

impl TierQueue {
    fn push(&mut self, frame: Frame) {
        let stream_id = frame.header.stream_id;
        let entry = self.per_stream.entry(stream_id).or_insert_with(|| {
            self.ready_streams.push_back(stream_id);
            VecDeque::new()
        });
        entry.push_back(frame);
    }

    fn pop(&mut self) -> Option<Frame> {
        while let Some(stream_id) = self.ready_streams.pop_front() {
            if let Some(queue) = self.per_stream.get_mut(&stream_id)
                && let Some(frame) = queue.pop_front()
            {
                if queue.is_empty() {
                    self.per_stream.remove(&stream_id);
                } else {
                    self.ready_streams.push_back(stream_id);
                }
                return Some(frame);
            }
            self.per_stream.remove(&stream_id);
        }
        None
    }

    fn purge_stream(&mut self, stream_id: u32) {
        self.per_stream.remove(&stream_id);
    }

    fn is_empty(&self) -> bool {
        self.per_stream.is_empty()
    }
}

#[derive(Default)]
struct SchedulerState {
    urgent: VecDeque<Frame>,
    high: TierQueue,
    normal: TierQueue,
    bulk: TierQueue,
    normal_wait: u8,
    bulk_wait: u8,
    draining: bool,
    closed: bool,
}

impl SchedulerState {
    fn has_pending(&self) -> bool {
        !self.urgent.is_empty()
            || !self.high.is_empty()
            || !self.normal.is_empty()
            || !self.bulk.is_empty()
    }

    fn pop_next(&mut self) -> Option<(OutboundTier, Frame)> {
        if let Some(frame) = self.urgent.pop_front() {
            return Some((OutboundTier::Urgent, frame));
        }

        let has_high = !self.high.is_empty();
        let has_normal = !self.normal.is_empty();
        let has_bulk = !self.bulk.is_empty();

        if !has_normal {
            self.normal_wait = 0;
        }
        if !has_bulk {
            self.bulk_wait = 0;
        }

        // Independent starvation guards: Normal and Bulk track consecutive waits
        // separately so granting Bulk a slot never resets Normal's turn.
        if has_normal
            && self.normal_wait >= NORMAL_ANTI_STARVATION_QUANTUM
            && let Some(frame) = self.normal.pop()
        {
            self.normal_wait = 0;
            if has_bulk {
                self.bulk_wait = self.bulk_wait.saturating_add(1);
            }
            return Some((OutboundTier::Normal, frame));
        }

        if has_bulk
            && self.bulk_wait >= BULK_ANTI_STARVATION_QUANTUM
            && let Some(frame) = self.bulk.pop()
        {
            self.bulk_wait = 0;
            if has_normal {
                self.normal_wait = self.normal_wait.saturating_add(1);
            }
            return Some((OutboundTier::Bulk, frame));
        }

        if has_high && let Some(frame) = self.high.pop() {
            if has_normal {
                self.normal_wait = self.normal_wait.saturating_add(1);
            }
            if has_bulk {
                self.bulk_wait = self.bulk_wait.saturating_add(1);
            }
            return Some((OutboundTier::High, frame));
        }

        if has_normal && let Some(frame) = self.normal.pop() {
            self.normal_wait = 0;
            if has_bulk {
                self.bulk_wait = self.bulk_wait.saturating_add(1);
            }
            return Some((OutboundTier::Normal, frame));
        }

        if has_bulk && let Some(frame) = self.bulk.pop() {
            self.bulk_wait = 0;
            return Some((OutboundTier::Bulk, frame));
        }

        None
    }
}

struct OutboundScheduler {
    state: StdMutex<SchedulerState>,
    notify: Notify,
}

impl OutboundScheduler {
    fn new() -> Self {
        Self {
            state: StdMutex::new(SchedulerState::default()),
            notify: Notify::new(),
        }
    }

    fn enqueue(&self, tier: OutboundTier, frame: Frame) -> Result<(), ProtocolError> {
        let mut state = self.state.lock().expect("scheduler lock poisoned");
        if state.closed || state.draining {
            return Err(ProtocolError::MuxClosed);
        }
        match tier {
            OutboundTier::Urgent => state.urgent.push_back(frame),
            OutboundTier::High => state.high.push(frame),
            OutboundTier::Normal => state.normal.push(frame),
            OutboundTier::Bulk => state.bulk.push(frame),
        }
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    fn enqueue_urgent_best_effort(&self, frame: Frame) {
        let mut state = self.state.lock().expect("scheduler lock poisoned");
        if state.closed {
            return;
        }
        state.urgent.push_back(frame);
        drop(state);
        self.notify.notify_one();
    }

    fn purge_stream(&self, stream_id: u32) {
        let mut state = self.state.lock().expect("scheduler lock poisoned");
        state.high.purge_stream(stream_id);
        state.normal.purge_stream(stream_id);
        state.bulk.purge_stream(stream_id);
    }

    fn begin_drain(&self) {
        let mut state = self.state.lock().expect("scheduler lock poisoned");
        state.draining = true;
        drop(state);
        self.notify.notify_waiters();
    }

    fn close_immediate(&self) {
        let mut state = self.state.lock().expect("scheduler lock poisoned");
        state.closed = true;
        state.draining = true;
        state.urgent.clear();
        state.high = TierQueue::default();
        state.normal = TierQueue::default();
        state.bulk = TierQueue::default();
        drop(state);
        self.notify.notify_waiters();
    }

    async fn next_frame(&self) -> Option<(OutboundTier, Frame)> {
        loop {
            let notified = self.notify.notified();
            {
                let mut state = self.state.lock().expect("scheduler lock poisoned");
                if state.closed {
                    return None;
                }
                if let Some(item) = state.pop_next() {
                    return Some(item);
                }
                if state.draining {
                    return None;
                }
            }
            notified.await;
        }
    }

    fn has_pending(&self) -> bool {
        let state = self.state.lock().expect("scheduler lock poisoned");
        state.has_pending()
    }
}

struct StreamRecvState {
    queue: VecDeque<Bytes>,
    buffered_bytes: usize,
    window_capacity: usize,
    unacked_consumed_bytes: usize,
    remote_fin: bool,
    reset: bool,
    cancelled: bool,
    mux_closed: bool,
    dropped_by_local: bool,
    flow_violation: Option<&'static str>,
}

impl StreamRecvState {
    fn new(window_capacity: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            buffered_bytes: 0,
            window_capacity,
            unacked_consumed_bytes: 0,
            remote_fin: false,
            reset: false,
            cancelled: false,
            mux_closed: false,
            dropped_by_local: false,
            flow_violation: None,
        }
    }

    fn clear_queue(&mut self, counters: &MuxCounters) {
        let drained = self.buffered_bytes;
        self.queue.clear();
        self.buffered_bytes = 0;
        counters.sub_buffered_recv(drained);
    }
}

fn encode_window_bytes(window: usize) -> Bytes {
    let value = u32::try_from(window).unwrap_or(u32::MAX);
    Bytes::copy_from_slice(&value.to_be_bytes())
}

fn decode_advertised_window(payload: &[u8]) -> Option<usize> {
    if payload.len() != 4 {
        return None;
    }
    let window = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if window == 0 || window > MAX_FRAME_PAYLOAD_BYTES {
        return None;
    }
    Some(window)
}

struct StreamSendState {
    send_window: usize,
    peer_window_capacity: Option<usize>,
    local_fin: bool,
    reset: bool,
    cancelled: bool,
    mux_closed: bool,
}

impl StreamSendState {
    fn new(initial_peer_window: Option<usize>) -> Self {
        Self {
            send_window: initial_peer_window.unwrap_or(0),
            peer_window_capacity: initial_peer_window,
            local_fin: false,
            reset: false,
            cancelled: false,
            mux_closed: false,
        }
    }
}

struct StreamEntry {
    id: u32,
    channel: ChannelKind,
    next_seq: AtomicU64,
    recv: StdMutex<StreamRecvState>,
    recv_notify: Notify,
    send: StdMutex<StreamSendState>,
    send_notify: Notify,
}

impl StreamEntry {
    fn new(
        id: u32,
        channel: ChannelKind,
        local_recv_window: usize,
        initial_peer_window: Option<usize>,
    ) -> Self {
        Self {
            id,
            channel,
            next_seq: AtomicU64::new(0),
            recv: StdMutex::new(StreamRecvState::new(local_recv_window)),
            recv_notify: Notify::new(),
            send: StdMutex::new(StreamSendState::new(initial_peer_window)),
            send_notify: Notify::new(),
        }
    }

    fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn mark_cancelled(&self, counters: &MuxCounters) {
        {
            let mut r = self.recv.lock().expect("recv lock poisoned");
            r.cancelled = true;
            r.clear_queue(counters);
        }
        {
            let mut s = self.send.lock().expect("send lock poisoned");
            s.cancelled = true;
        }
        self.recv_notify.notify_waiters();
        self.send_notify.notify_waiters();
    }

    fn mark_reset(&self, counters: &MuxCounters, flow_violation: Option<&'static str>) {
        {
            let mut r = self.recv.lock().expect("recv lock poisoned");
            r.reset = true;
            if flow_violation.is_some() {
                r.flow_violation = flow_violation;
            }
            r.clear_queue(counters);
        }
        {
            let mut s = self.send.lock().expect("send lock poisoned");
            s.reset = true;
        }
        self.recv_notify.notify_waiters();
        self.send_notify.notify_waiters();
    }

    fn mark_mux_closed(&self, counters: &MuxCounters) {
        {
            let mut r = self.recv.lock().expect("recv lock poisoned");
            r.mux_closed = true;
            if r.dropped_by_local {
                r.clear_queue(counters);
            }
        }
        {
            let mut s = self.send.lock().expect("send lock poisoned");
            s.mux_closed = true;
        }
        self.recv_notify.notify_waiters();
        self.send_notify.notify_waiters();
    }
}

struct MuxShared {
    config: MuxConfig,
    next_stream_id: AtomicU64,
    next_heartbeat_id: AtomicU64,
    closing: AtomicBool,
    closed: AtomicBool,
    streams: StdMutex<HashMap<u32, Arc<StreamEntry>>>,
    scheduler: OutboundScheduler,
    counters: MuxCounters,
    accept_tx: StdMutex<Option<mpsc::Sender<MuxStream>>>,
    pending_heartbeats: StdMutex<HashMap<u64, oneshot::Sender<Bytes>>>,
}

impl MuxShared {
    fn new(config: MuxConfig, accept_tx: mpsc::Sender<MuxStream>) -> Self {
        let initial_id = match config.role {
            MuxRole::Client => 1u64,
            MuxRole::Server => 2u64,
        };
        Self {
            config,
            next_stream_id: AtomicU64::new(initial_id),
            next_heartbeat_id: AtomicU64::new(1),
            closing: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            streams: StdMutex::new(HashMap::new()),
            scheduler: OutboundScheduler::new(),
            counters: MuxCounters::default(),
            accept_tx: StdMutex::new(Some(accept_tx)),
            pending_heartbeats: StdMutex::new(HashMap::new()),
        }
    }

    fn allocate_stream_id(&self) -> Result<u32, ProtocolError> {
        let id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        u32::try_from(id).map_err(|_| ProtocolError::MuxClosed)
    }

    fn remove_stream(&self, stream_id: u32) -> Option<Arc<StreamEntry>> {
        let mut map = self.streams.lock().expect("streams lock poisoned");
        let removed = map.remove(&stream_id);
        if removed.is_some() {
            self.counters
                .active_streams
                .store(map.len(), Ordering::Relaxed);
            self.counters.streams_closed.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    fn maybe_reap_stream(&self, stream_id: u32, entry: &StreamEntry) {
        let local_fin = entry.send.lock().expect("send lock poisoned").local_fin;
        let (remote_fin, dropped) = {
            let r = entry.recv.lock().expect("recv lock poisoned");
            (r.remote_fin, r.dropped_by_local)
        };
        if local_fin && remote_fin && dropped {
            self.remove_stream(stream_id);
        }
    }

    fn cancel_stream_internal(&self, stream_id: u32) -> Result<(), ProtocolError> {
        let entry = self
            .remove_stream(stream_id)
            .ok_or(ProtocolError::UnknownStream(stream_id))?;
        self.counters
            .streams_cancelled
            .fetch_add(1, Ordering::Relaxed);
        entry.mark_cancelled(&self.counters);
        self.scheduler.purge_stream(stream_id);
        let cancel_frame = Frame::empty(entry.channel, FrameFlags::CANCEL, stream_id, 0);
        self.scheduler.enqueue_urgent_best_effort(cancel_frame);
        Ok(())
    }

    fn shutdown_all(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.closing.store(true, Ordering::SeqCst);
        self.scheduler.close_immediate();
        {
            let mut tx = self.accept_tx.lock().expect("accept_tx lock poisoned");
            *tx = None;
        }
        {
            let mut hb = self
                .pending_heartbeats
                .lock()
                .expect("heartbeats lock poisoned");
            hb.clear();
        }
        let entries: Vec<Arc<StreamEntry>> = {
            let mut map = self.streams.lock().expect("streams lock poisoned");
            let list: Vec<_> = map.values().cloned().collect();
            map.clear();
            self.counters.active_streams.store(0, Ordering::Relaxed);
            list
        };
        for entry in entries {
            entry.mark_mux_closed(&self.counters);
        }
    }
}

struct MuxTasks {
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

/// Asynchronous bounded stream multiplexer running over any `AsyncRead + AsyncWrite`.
pub struct StreamMux {
    shared: Arc<MuxShared>,
    accept_rx: AsyncMutex<mpsc::Receiver<MuxStream>>,
    tasks: StdMutex<Option<MuxTasks>>,
}

impl StreamMux {
    /// Starts a client-role multiplexer (odd stream IDs) with default [`MuxConfig`].
    pub fn new_client<T>(io: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::with_config(io, MuxConfig::client())
    }

    /// Starts a server-role multiplexer (even stream IDs) with default [`MuxConfig`].
    pub fn new_server<T>(io: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::with_config(io, MuxConfig::server())
    }

    /// Starts a multiplexer over a combined `AsyncRead + AsyncWrite` transport.
    pub fn with_config<T>(io: T, config: MuxConfig) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(io);
        Self::from_split(reader, writer, config)
    }

    /// Starts a multiplexer over pre-split reader and writer halves.
    pub fn from_split<R, W>(reader: R, writer: W, config: MuxConfig) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let config = config.normalized();
        let (accept_tx, accept_rx) = mpsc::channel(config.max_open_streams);
        let shared = Arc::new(MuxShared::new(config, accept_tx));

        let reader_shared = Arc::clone(&shared);
        let reader_handle = tokio::spawn(async move {
            run_reader_loop(reader, reader_shared).await;
        });

        let writer_shared = Arc::clone(&shared);
        let writer_handle = tokio::spawn(async move {
            run_writer_loop(writer, writer_shared).await;
        });

        Self {
            shared,
            accept_rx: AsyncMutex::new(accept_rx),
            tasks: StdMutex::new(Some(MuxTasks {
                reader: reader_handle,
                writer: writer_handle,
            })),
        }
    }

    /// Opens a new bidirectional stream on the specified [`ChannelKind`].
    pub async fn open_stream(&self, channel: ChannelKind) -> Result<MuxStream, ProtocolError> {
        if self.shared.closing.load(Ordering::SeqCst) || self.shared.closed.load(Ordering::SeqCst) {
            return Err(ProtocolError::MuxClosed);
        }

        let stream_id = self.shared.allocate_stream_id()?;
        let entry = Arc::new(StreamEntry::new(
            stream_id,
            channel,
            self.shared.config.stream_window_bytes,
            None,
        ));

        {
            let mut map = self.shared.streams.lock().expect("streams lock poisoned");
            if map.len() >= self.shared.config.max_open_streams {
                return Err(ProtocolError::TooManyStreams {
                    max: self.shared.config.max_open_streams,
                });
            }
            if map.contains_key(&stream_id) {
                return Err(ProtocolError::DuplicateStream(stream_id));
            }
            map.insert(stream_id, Arc::clone(&entry));
            self.shared
                .counters
                .active_streams
                .store(map.len(), Ordering::Relaxed);
        }

        let open_frame = Frame::new(
            channel,
            FrameFlags::OPEN,
            stream_id,
            entry.next_seq(),
            encode_window_bytes(self.shared.config.stream_window_bytes),
        )?;
        if let Err(err) = self
            .shared
            .scheduler
            .enqueue(OutboundTier::from(channel.priority()), open_frame)
        {
            self.shared.remove_stream(stream_id);
            return Err(err);
        }

        self.shared
            .counters
            .streams_opened_local
            .fetch_add(1, Ordering::Relaxed);

        Ok(MuxStream::new(Arc::clone(&self.shared), entry))
    }

    /// Accepts the next stream opened by the remote peer, returning `None` once
    /// the multiplexer closes.
    pub async fn accept_stream(&self) -> Option<MuxStream> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv().await
    }

    /// Immediately cancels a stream by ID, waking local waiters, purging unsent
    /// frames, and emitting an urgent `CANCEL` frame to the remote peer.
    pub async fn cancel_stream(&self, stream_id: u32) -> Result<(), ProtocolError> {
        self.shared.cancel_stream_internal(stream_id)
    }

    /// Sends a connection-level `HEARTBEAT` frame and awaits the remote `ACK`
    /// echoing the payload.
    pub async fn send_heartbeat(&self, payload: impl Into<Bytes>) -> Result<Bytes, ProtocolError> {
        if self.shared.closing.load(Ordering::SeqCst) || self.shared.closed.load(Ordering::SeqCst) {
            return Err(ProtocolError::MuxClosed);
        }
        let payload = payload.into();
        let hb_id = self
            .shared
            .next_heartbeat_id
            .fetch_add(1, Ordering::Relaxed);
        let frame = Frame::new(
            ChannelKind::Control,
            FrameFlags::HEARTBEAT,
            0,
            hb_id,
            payload,
        )?;

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self
                .shared
                .pending_heartbeats
                .lock()
                .expect("heartbeats lock poisoned");
            pending.insert(hb_id, tx);
        }

        if let Err(err) = self.shared.scheduler.enqueue(OutboundTier::Urgent, frame) {
            self.shared
                .pending_heartbeats
                .lock()
                .expect("heartbeats lock poisoned")
                .remove(&hb_id);
            return Err(err);
        }

        self.shared
            .counters
            .heartbeats_sent
            .fetch_add(1, Ordering::Relaxed);

        rx.await.map_err(|_| ProtocolError::MuxClosed)
    }

    /// Gracefully drains already-queued outbound frames, closes the underlying
    /// transport, and stops background reader/writer tasks.
    pub async fn close(&self) {
        self.shared.closing.store(true, Ordering::SeqCst);
        self.shared.scheduler.begin_drain();

        let tasks = self.tasks.lock().expect("tasks lock poisoned").take();

        if let Some(MuxTasks { reader, writer }) = tasks {
            let drain_timeout = self.shared.config.close_drain_timeout;
            let mut writer = writer;
            if tokio::time::timeout(drain_timeout, &mut writer)
                .await
                .is_err()
            {
                writer.abort();
                let _ = writer.await;
            }
            self.shared.shutdown_all();
            reader.abort();
            let _ = reader.await;
        } else {
            self.shared.shutdown_all();
        }
    }

    /// Returns `true` if the multiplexer has closed or is closing.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst) || self.shared.closing.load(Ordering::SeqCst)
    }

    /// Returns a point-in-time metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> MuxMetrics {
        self.shared.counters.snapshot()
    }
}

impl Drop for StreamMux {
    fn drop(&mut self) {
        self.shared.shutdown_all();
        if let Ok(mut guard) = self.tasks.lock()
            && let Some(MuxTasks { reader, writer }) = guard.take()
        {
            reader.abort();
            writer.abort();
        }
    }
}

struct StreamHandle {
    shared: Arc<MuxShared>,
    entry: Arc<StreamEntry>,
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        let (remote_fin, already_terminated) = {
            let mut recv = self.entry.recv.lock().expect("recv lock poisoned");
            recv.dropped_by_local = true;
            recv.clear_queue(&self.shared.counters);
            (
                recv.remote_fin,
                recv.cancelled || recv.reset || recv.mux_closed,
            )
        };

        if already_terminated {
            self.shared.remove_stream(self.entry.id);
            return;
        }

        if !remote_fin {
            // Peer has not finished sending and no local handle remains to drain
            // inbound data or emit WINDOW_UPDATEs. Cancel urgently and reap state
            // so a peer blocked on flow control unblocks immediately.
            let _ = self.shared.cancel_stream_internal(self.entry.id);
            return;
        }

        let should_send_fin = {
            let mut send = self.entry.send.lock().expect("send lock poisoned");
            if !send.local_fin && !send.cancelled && !send.reset && !send.mux_closed {
                send.local_fin = true;
                true
            } else {
                false
            }
        };

        if should_send_fin {
            let fin = Frame::empty(
                self.entry.channel,
                FrameFlags::FIN,
                self.entry.id,
                self.entry.next_seq(),
            );
            let _ = self
                .shared
                .scheduler
                .enqueue(OutboundTier::from(self.entry.channel.priority()), fin);
        }

        self.shared.remove_stream(self.entry.id);
    }
}

/// Full-duplex multiplexed stream handle.
///
/// Both [`send`](Self::send) and [`recv`](Self::recv) take `&self` and use
/// independent internal locks, so a stream may be used concurrently or split
/// via [`split`](Self::split).
pub struct MuxStream {
    handle: Arc<StreamHandle>,
}

/// Owned read half of a [`MuxStream`].
pub struct MuxStreamReader {
    handle: Arc<StreamHandle>,
}

impl Drop for MuxStreamReader {
    fn drop(&mut self) {
        // If this is the final handle, StreamHandle::drop immediately performs
        // full stream teardown right after this Drop returns.
        if Arc::strong_count(&self.handle) <= 1 {
            return;
        }
        let should_cancel = {
            let mut recv = self.handle.entry.recv.lock().expect("recv lock poisoned");
            recv.dropped_by_local = true;
            let had_buffered = recv.buffered_bytes > 0;
            recv.clear_queue(&self.handle.shared.counters);
            !recv.remote_fin && !recv.cancelled && !recv.reset && !recv.mux_closed && had_buffered
        };
        if should_cancel {
            let _ = self
                .handle
                .shared
                .cancel_stream_internal(self.handle.entry.id);
        }
    }
}

/// Owned write half of a [`MuxStream`].
pub struct MuxStreamWriter {
    handle: Arc<StreamHandle>,
}

impl MuxStream {
    fn new(shared: Arc<MuxShared>, entry: Arc<StreamEntry>) -> Self {
        Self {
            handle: Arc::new(StreamHandle { shared, entry }),
        }
    }

    /// Returns this stream's unique ID.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.handle.entry.id
    }

    /// Returns this stream's [`ChannelKind`].
    #[must_use]
    pub fn channel(&self) -> ChannelKind {
        self.handle.entry.channel
    }

    /// Splits this stream into independent owned read and write halves.
    #[must_use]
    pub fn split(self) -> (MuxStreamReader, MuxStreamWriter) {
        let reader = MuxStreamReader {
            handle: Arc::clone(&self.handle),
        };
        let writer = MuxStreamWriter {
            handle: self.handle,
        };
        (reader, writer)
    }

    /// Sends bytes on this stream, automatically chunking to obey per-stream
    /// flow-control windows and bulk anti-starvation chunk sizes.
    pub async fn send(&self, data: impl Into<Bytes>) -> Result<(), ProtocolError> {
        send_stream_bytes(&self.handle, data.into()).await
    }

    /// Sends a single atomic `DATA` frame without splitting.
    ///
    /// Fails with [`ProtocolError::FlowControlViolation`] if `data.len()`
    /// exceeds the peer's advertised stream window, or
    /// [`ProtocolError::PayloadTooLarge`] if it exceeds
    /// [`MAX_FRAME_PAYLOAD_BYTES`].
    pub async fn send_message(&self, data: impl Into<Bytes>) -> Result<(), ProtocolError> {
        send_stream_message(&self.handle, data.into()).await
    }

    /// Serializes and sends a [`ControlEnvelope`] as a single atomic frame.
    pub async fn send_control(&self, envelope: &ControlEnvelope) -> Result<(), ProtocolError> {
        let payload = envelope.encode_json_bytes()?;
        self.send_message(payload).await
    }

    /// Receives the next `DATA` payload chunk on this stream.
    ///
    /// Returns `Ok(None)` on clean remote `FIN` after all buffered data is read.
    pub async fn recv(&self) -> Result<Option<Bytes>, ProtocolError> {
        recv_stream_bytes(&self.handle).await
    }

    /// Receives the next frame and decodes it as a [`ControlEnvelope`].
    pub async fn recv_control(&self) -> Result<Option<ControlEnvelope>, ProtocolError> {
        match self.recv().await? {
            Some(bytes) => Ok(Some(ControlEnvelope::decode_json_bytes(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Half-closes the outbound direction by sending `FIN` (idempotent).
    pub async fn finish(&self) -> Result<(), ProtocolError> {
        finish_stream(&self.handle)
    }

    /// Cancels this stream immediately on both ends.
    pub async fn cancel(&self) -> Result<(), ProtocolError> {
        self.handle
            .shared
            .cancel_stream_internal(self.handle.entry.id)
    }
}

impl MuxStreamReader {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.handle.entry.id
    }

    #[must_use]
    pub fn channel(&self) -> ChannelKind {
        self.handle.entry.channel
    }

    pub async fn recv(&self) -> Result<Option<Bytes>, ProtocolError> {
        recv_stream_bytes(&self.handle).await
    }

    pub async fn recv_control(&self) -> Result<Option<ControlEnvelope>, ProtocolError> {
        match self.recv().await? {
            Some(bytes) => Ok(Some(ControlEnvelope::decode_json_bytes(&bytes)?)),
            None => Ok(None),
        }
    }

    pub async fn cancel(&self) -> Result<(), ProtocolError> {
        self.handle
            .shared
            .cancel_stream_internal(self.handle.entry.id)
    }
}

impl MuxStreamWriter {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.handle.entry.id
    }

    #[must_use]
    pub fn channel(&self) -> ChannelKind {
        self.handle.entry.channel
    }

    pub async fn send(&self, data: impl Into<Bytes>) -> Result<(), ProtocolError> {
        send_stream_bytes(&self.handle, data.into()).await
    }

    pub async fn send_message(&self, data: impl Into<Bytes>) -> Result<(), ProtocolError> {
        send_stream_message(&self.handle, data.into()).await
    }

    pub async fn send_control(&self, envelope: &ControlEnvelope) -> Result<(), ProtocolError> {
        let payload = envelope.encode_json_bytes()?;
        self.send_message(payload).await
    }

    pub async fn finish(&self) -> Result<(), ProtocolError> {
        finish_stream(&self.handle)
    }

    pub async fn cancel(&self) -> Result<(), ProtocolError> {
        self.handle
            .shared
            .cancel_stream_internal(self.handle.entry.id)
    }
}

fn check_send_open(state: &StreamSendState, stream_id: u32) -> Result<(), ProtocolError> {
    if state.cancelled {
        return Err(ProtocolError::StreamCancelled(stream_id));
    }
    if state.reset || state.local_fin {
        return Err(ProtocolError::StreamClosed(stream_id));
    }
    if state.mux_closed {
        return Err(ProtocolError::MuxClosed);
    }
    Ok(())
}

async fn send_stream_bytes(handle: &StreamHandle, mut data: Bytes) -> Result<(), ProtocolError> {
    if data.is_empty() {
        return Ok(());
    }
    let entry = &handle.entry;
    let config = handle.shared.config;
    let is_bulk = entry.channel.priority() == ChannelPriority::Bulk;
    let tier = OutboundTier::from(entry.channel.priority());

    while !data.is_empty() {
        let to_send = loop {
            let notified = entry.send_notify.notified();
            {
                let mut state = entry.send.lock().expect("send lock poisoned");
                check_send_open(&state, entry.id)?;
                if let Some(peer_cap) = state.peer_window_capacity
                    && state.send_window > 0
                {
                    let max_chunk = if is_bulk {
                        config.bulk_chunk_bytes.min(peer_cap)
                    } else {
                        peer_cap.min(MAX_FRAME_PAYLOAD_BYTES)
                    };
                    let take = data.len().min(state.send_window).min(max_chunk.max(1));
                    state.send_window -= take;
                    break take;
                }
            }
            notified.await;
        };

        let chunk = data.split_to(to_send);
        let frame = Frame::new(
            entry.channel,
            FrameFlags::DATA,
            entry.id,
            entry.next_seq(),
            chunk,
        )?;
        handle.shared.scheduler.enqueue(tier, frame)?;
    }

    Ok(())
}

async fn send_stream_message(handle: &StreamHandle, data: Bytes) -> Result<(), ProtocolError> {
    if data.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge {
            len: data.len(),
            max: MAX_FRAME_PAYLOAD_BYTES,
        });
    }
    let entry = &handle.entry;
    let needed = data.len();
    loop {
        let notified = entry.send_notify.notified();
        {
            let mut state = entry.send.lock().expect("send lock poisoned");
            check_send_open(&state, entry.id)?;
            if let Some(peer_cap) = state.peer_window_capacity {
                if needed > peer_cap {
                    return Err(ProtocolError::FlowControlViolation {
                        stream_id: entry.id,
                        reason: "atomic message exceeds peer stream window",
                    });
                }
                if state.send_window >= needed {
                    state.send_window -= needed;
                    break;
                }
            }
        }
        notified.await;
    }

    let frame = Frame::new(
        entry.channel,
        FrameFlags::DATA,
        entry.id,
        entry.next_seq(),
        data,
    )?;
    let tier = OutboundTier::from(entry.channel.priority());
    handle.shared.scheduler.enqueue(tier, frame)
}

async fn recv_stream_bytes(handle: &StreamHandle) -> Result<Option<Bytes>, ProtocolError> {
    let entry = &handle.entry;
    loop {
        let notified = entry.recv_notify.notified();
        let (result, window_credit) = {
            let mut state = entry.recv.lock().expect("recv lock poisoned");
            if let Some(chunk) = state.queue.pop_front() {
                let len = chunk.len();
                state.buffered_bytes -= len;
                handle.shared.counters.sub_buffered_recv(len);
                state.unacked_consumed_bytes += len;

                let threshold = (state.window_capacity / 4).max(1);
                let credit = if !state.remote_fin
                    && !state.reset
                    && !state.cancelled
                    && !state.mux_closed
                    && (state.unacked_consumed_bytes >= threshold
                        || (state.queue.is_empty() && state.unacked_consumed_bytes > 0))
                {
                    let c = state.unacked_consumed_bytes;
                    state.unacked_consumed_bytes = 0;
                    c
                } else {
                    0
                };
                (Some(Ok(Some(chunk))), credit)
            } else if let Some(reason) = state.flow_violation {
                (
                    Some(Err(ProtocolError::FlowControlViolation {
                        stream_id: entry.id,
                        reason,
                    })),
                    0,
                )
            } else if state.cancelled {
                (Some(Err(ProtocolError::StreamCancelled(entry.id))), 0)
            } else if state.reset {
                (Some(Err(ProtocolError::StreamClosed(entry.id))), 0)
            } else if state.remote_fin {
                (Some(Ok(None)), 0)
            } else if state.mux_closed {
                (Some(Err(ProtocolError::MuxClosed)), 0)
            } else {
                (None, 0)
            }
        };

        if window_credit > 0 {
            let credit_u32 = u32::try_from(window_credit).unwrap_or(u32::MAX);
            if let Ok(update) = Frame::new(
                entry.channel,
                FrameFlags::WINDOW_UPDATE,
                entry.id,
                0,
                Bytes::copy_from_slice(&credit_u32.to_be_bytes()),
            ) {
                handle.shared.scheduler.enqueue_urgent_best_effort(update);
                handle
                    .shared
                    .counters
                    .window_updates_sent
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        if let Some(res) = result {
            return res;
        }
        notified.await;
    }
}

fn finish_stream(handle: &StreamHandle) -> Result<(), ProtocolError> {
    let entry = &handle.entry;
    let should_send = {
        let mut state = entry.send.lock().expect("send lock poisoned");
        if state.cancelled {
            return Err(ProtocolError::StreamCancelled(entry.id));
        }
        if state.reset {
            return Err(ProtocolError::StreamClosed(entry.id));
        }
        if state.mux_closed {
            return Err(ProtocolError::MuxClosed);
        }
        if state.local_fin {
            false
        } else {
            state.local_fin = true;
            true
        }
    };

    if should_send {
        let fin = Frame::empty(entry.channel, FrameFlags::FIN, entry.id, entry.next_seq());
        handle
            .shared
            .scheduler
            .enqueue(OutboundTier::from(entry.channel.priority()), fin)?;
    }
    Ok(())
}

async fn run_writer_loop<W: AsyncWrite + Unpin>(mut writer: W, shared: Arc<MuxShared>) {
    while let Some((tier, frame)) = shared.scheduler.next_frame().await {
        let payload_len = frame.payload.len() as u64;
        if write_frame_unflushed(&mut writer, &frame).await.is_err() {
            shared.shutdown_all();
            return;
        }

        shared.counters.frames_sent.fetch_add(1, Ordering::Relaxed);
        shared
            .counters
            .bytes_sent
            .fetch_add(payload_len, Ordering::Relaxed);
        match tier {
            OutboundTier::Urgent => {}
            OutboundTier::High => {
                shared
                    .counters
                    .high_priority_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
            }
            OutboundTier::Normal => {
                shared
                    .counters
                    .normal_priority_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
            }
            OutboundTier::Bulk => {
                shared
                    .counters
                    .bulk_priority_frames_sent
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        // Flush promptly whenever no additional frames are immediately queued,
        // or after every urgent/high-priority frame for minimal interactive latency.
        if (matches!(tier, OutboundTier::Urgent | OutboundTier::High)
            || !shared.scheduler.has_pending())
            && writer.flush().await.is_err()
        {
            shared.shutdown_all();
            return;
        }
    }
    let _ = writer.flush().await;
}

async fn run_reader_loop<R: AsyncRead + Unpin>(mut reader: R, shared: Arc<MuxShared>) {
    loop {
        let frame = match read_frame(&mut reader).await {
            Ok(frame) => frame,
            Err(_) => {
                shared.shutdown_all();
                return;
            }
        };

        shared
            .counters
            .frames_received
            .fetch_add(1, Ordering::Relaxed);
        shared
            .counters
            .bytes_received
            .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);

        let flags = frame.header.flags;
        let stream_id = frame.header.stream_id;

        // Connection-level heartbeat handling.
        if flags.contains(FrameFlags::HEARTBEAT) {
            if flags.contains(FrameFlags::ACK) {
                let waiter = shared
                    .pending_heartbeats
                    .lock()
                    .expect("heartbeats lock poisoned")
                    .remove(&frame.header.seq);
                if let Some(tx) = waiter {
                    let _ = tx.send(frame.payload);
                }
            } else {
                shared
                    .counters
                    .heartbeats_received
                    .fetch_add(1, Ordering::Relaxed);
                if let Ok(ack) = Frame::new(
                    ChannelKind::Control,
                    FrameFlags::HEARTBEAT | FrameFlags::ACK,
                    0,
                    frame.header.seq,
                    frame.payload,
                ) {
                    shared.scheduler.enqueue_urgent_best_effort(ack);
                }
            }
            continue;
        }

        // Acceptor window advertisement reply (OPEN|ACK) for a locally-opened stream.
        if flags.contains(FrameFlags::OPEN | FrameFlags::ACK) {
            let entry = {
                let map = shared.streams.lock().expect("streams lock poisoned");
                map.get(&stream_id).cloned()
            };
            let Some(entry) = entry else {
                continue;
            };
            let Some(peer_window) = decode_advertised_window(&frame.payload) else {
                fail_stream_flow_control(&shared, &entry, "malformed OPEN ACK window");
                continue;
            };
            let duplicate = {
                let mut send = entry.send.lock().expect("send lock poisoned");
                if send.peer_window_capacity.is_some() {
                    true
                } else {
                    send.peer_window_capacity = Some(peer_window);
                    send.send_window = peer_window;
                    false
                }
            };
            if duplicate {
                fail_stream_flow_control(&shared, &entry, "duplicate OPEN ACK");
                continue;
            }
            entry.send_notify.notify_waiters();
            continue;
        }

        // Stream creation on OPEN.
        if flags.contains(FrameFlags::OPEN) {
            if stream_id == 0
                || flags.contains(FrameFlags::DATA)
                || flags.contains(FrameFlags::WINDOW_UPDATE)
            {
                let rst = Frame::empty(frame.header.channel, FrameFlags::RST, stream_id, 0);
                shared.scheduler.enqueue_urgent_best_effort(rst);
                shared
                    .counters
                    .streams_reset
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let peer_window = if frame.payload.is_empty() {
                shared.config.stream_window_bytes
            } else if let Some(window) = decode_advertised_window(&frame.payload) {
                window
            } else {
                let rst = Frame::empty(frame.header.channel, FrameFlags::RST, stream_id, 0);
                shared.scheduler.enqueue_urgent_best_effort(rst);
                shared
                    .counters
                    .flow_control_violations
                    .fetch_add(1, Ordering::Relaxed);
                shared
                    .counters
                    .streams_reset
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };

            let created = {
                let mut map = shared.streams.lock().expect("streams lock poisoned");
                if map.contains_key(&stream_id) || map.len() >= shared.config.max_open_streams {
                    None
                } else {
                    let entry = Arc::new(StreamEntry::new(
                        stream_id,
                        frame.header.channel,
                        shared.config.stream_window_bytes,
                        Some(peer_window),
                    ));
                    map.insert(stream_id, Arc::clone(&entry));
                    shared
                        .counters
                        .active_streams
                        .store(map.len(), Ordering::Relaxed);
                    Some(entry)
                }
            };

            match created {
                Some(entry) => {
                    shared
                        .counters
                        .streams_accepted_remote
                        .fetch_add(1, Ordering::Relaxed);
                    let stream = MuxStream::new(Arc::clone(&shared), entry);
                    let send_result = {
                        let guard = shared.accept_tx.lock().expect("accept_tx lock poisoned");
                        match guard.as_ref() {
                            Some(tx) => tx.try_send(stream).map_err(|err| match err {
                                mpsc::error::TrySendError::Full(s)
                                | mpsc::error::TrySendError::Closed(s) => s,
                            }),
                            None => Err(stream),
                        }
                    };
                    if let Err(unaccepted_stream) = send_result {
                        shared.remove_stream(stream_id);
                        unaccepted_stream
                            .handle
                            .entry
                            .mark_reset(&shared.counters, None);
                        drop(unaccepted_stream);
                        let rst = Frame::empty(frame.header.channel, FrameFlags::RST, stream_id, 0);
                        shared.scheduler.enqueue_urgent_best_effort(rst);
                        shared
                            .counters
                            .streams_reset
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if let Ok(open_ack) = Frame::new(
                        frame.header.channel,
                        FrameFlags::OPEN | FrameFlags::ACK,
                        stream_id,
                        0,
                        encode_window_bytes(shared.config.stream_window_bytes),
                    ) {
                        shared.scheduler.enqueue_urgent_best_effort(open_ack);
                    }
                }
                None => {
                    let rst = Frame::empty(frame.header.channel, FrameFlags::RST, stream_id, 0);
                    shared.scheduler.enqueue_urgent_best_effort(rst);
                    shared
                        .counters
                        .streams_reset
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
        }

        // Look up existing stream entry for subsequent flags.
        let entry = {
            let map = shared.streams.lock().expect("streams lock poisoned");
            map.get(&stream_id).cloned()
        };
        let Some(entry) = entry else {
            // Late frame for an already-closed/cancelled stream: ignore safely.
            continue;
        };

        if !flags.contains(FrameFlags::OPEN) && flags.contains(FrameFlags::WINDOW_UPDATE) {
            let credit = if frame.payload.len() == 4 {
                u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]) as usize
            } else {
                0
            };

            if credit == 0 {
                fail_stream_flow_control(&shared, &entry, "malformed or zero WINDOW_UPDATE");
                continue;
            }

            let err_reason = {
                let mut send = entry.send.lock().expect("send lock poisoned");
                if send.peer_window_capacity.is_none() {
                    Some("WINDOW_UPDATE received before OPEN ACK")
                } else {
                    match send.send_window.checked_add(credit) {
                        Some(updated) if updated <= u32::MAX as usize => {
                            send.send_window = updated;
                            None
                        }
                        _ => Some("WINDOW_UPDATE overflow"),
                    }
                }
            };
            if let Some(reason) = err_reason {
                fail_stream_flow_control(&shared, &entry, reason);
                continue;
            }
            shared
                .counters
                .window_updates_received
                .fetch_add(1, Ordering::Relaxed);
            entry.send_notify.notify_waiters();
        } else if !flags.contains(FrameFlags::OPEN) && flags.contains(FrameFlags::DATA) {
            let payload_len = frame.payload.len();
            enum DataAction {
                Accepted,
                DroppedByLocal,
                FlowViolation,
                Ignore,
            }
            let action = {
                let mut recv = entry.recv.lock().expect("recv lock poisoned");
                if recv.cancelled || recv.reset {
                    DataAction::Ignore
                } else if recv.dropped_by_local {
                    DataAction::DroppedByLocal
                } else if recv.buffered_bytes.saturating_add(payload_len) > recv.window_capacity {
                    DataAction::FlowViolation
                } else {
                    if payload_len > 0 {
                        recv.buffered_bytes += payload_len;
                        shared.counters.add_buffered_recv(payload_len);
                        recv.queue.push_back(frame.payload);
                    }
                    DataAction::Accepted
                }
            };

            match action {
                DataAction::Accepted => entry.recv_notify.notify_one(),
                DataAction::DroppedByLocal => {
                    let _ = shared.cancel_stream_internal(stream_id);
                    continue;
                }
                DataAction::FlowViolation => {
                    fail_stream_flow_control(
                        &shared,
                        &entry,
                        "peer exceeded advertised receive window",
                    );
                    continue;
                }
                DataAction::Ignore => {}
            }
        }

        if flags.contains(FrameFlags::FIN) {
            {
                let mut recv = entry.recv.lock().expect("recv lock poisoned");
                recv.remote_fin = true;
            }
            entry.recv_notify.notify_waiters();
            shared.maybe_reap_stream(stream_id, &entry);
        }

        if flags.contains(FrameFlags::CANCEL) {
            shared.remove_stream(stream_id);
            shared
                .counters
                .streams_cancelled
                .fetch_add(1, Ordering::Relaxed);
            shared.scheduler.purge_stream(stream_id);
            entry.mark_cancelled(&shared.counters);
        } else if flags.contains(FrameFlags::RST) {
            shared.remove_stream(stream_id);
            shared
                .counters
                .streams_reset
                .fetch_add(1, Ordering::Relaxed);
            shared.scheduler.purge_stream(stream_id);
            entry.mark_reset(&shared.counters, None);
        }
    }
}

fn fail_stream_flow_control(shared: &MuxShared, entry: &StreamEntry, reason: &'static str) {
    shared.remove_stream(entry.id);
    shared
        .counters
        .flow_control_violations
        .fetch_add(1, Ordering::Relaxed);
    shared
        .counters
        .streams_reset
        .fetch_add(1, Ordering::Relaxed);
    shared.scheduler.purge_stream(entry.id);
    entry.mark_reset(&shared.counters, Some(reason));
    let rst = Frame::empty(entry.channel, FrameFlags::RST, entry.id, 0);
    shared.scheduler.enqueue_urgent_best_effort(rst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{FrameHeader, PROTOCOL_VERSION, write_frame};
    use crate::messages::{BarrierPhase, ControlMessage};
    use std::time::Instant;

    #[tokio::test]
    async fn bidirectional_control_and_stream_id_parity() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let client = Arc::new(StreamMux::new_client(a));
        let server = Arc::new(StreamMux::new_server(b));

        // Open streams concurrently from both sides; odd IDs for client, even for server.
        let c1 = client.open_stream(ChannelKind::Control).await.unwrap();
        let c2 = client.open_stream(ChannelKind::Pty).await.unwrap();
        let s1 = server.open_stream(ChannelKind::StatusPush).await.unwrap();
        let s2 = server.open_stream(ChannelKind::InboxPush).await.unwrap();

        assert_eq!(c1.id(), 1);
        assert_eq!(c2.id(), 3);
        assert_eq!(s1.id(), 2);
        assert_eq!(s2.id(), 4);

        let srv_c1 = server.accept_stream().await.unwrap();
        let srv_c2 = server.accept_stream().await.unwrap();
        let cli_s1 = client.accept_stream().await.unwrap();
        let cli_s2 = client.accept_stream().await.unwrap();

        assert_eq!(srv_c1.id(), 1);
        assert_eq!(srv_c1.channel(), ChannelKind::Control);
        assert_eq!(srv_c2.id(), 3);
        assert_eq!(cli_s1.id(), 2);
        assert_eq!(cli_s2.id(), 4);

        let hello = ControlEnvelope::new(
            1,
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                vm_epoch: 9,
                account_key: "acct-1".to_string(),
                client_nonce: "abc".to_string(),
            },
        );
        c1.send_control(&hello).await.unwrap();
        assert_eq!(srv_c1.recv_control().await.unwrap(), Some(hello));

        let ack = ControlEnvelope::new(
            1,
            ControlMessage::HelloAck {
                vm_epoch: 9,
                guest_version: "8.0.0".to_string(),
                capabilities: vec!["mux-v1".to_string()],
            },
        );
        srv_c1.send_control(&ack).await.unwrap();
        assert_eq!(c1.recv_control().await.unwrap(), Some(ack));

        c1.finish().await.unwrap();
        srv_c1.finish().await.unwrap();
        assert_eq!(srv_c1.recv().await.unwrap(), None);
        assert_eq!(c1.recv().await.unwrap(), None);

        // Heartbeat roundtrip
        let echoed = client
            .send_heartbeat(Bytes::from_static(b"ping-42"))
            .await
            .unwrap();
        assert_eq!(echoed, Bytes::from_static(b"ping-42"));

        drop((c1, c2, s1, s2, srv_c1, srv_c2, cli_s1, cli_s2));
        client.close().await;
        assert!(server.accept_stream().await.is_none());
        server.close().await;
    }

    #[tokio::test]
    async fn workstation_saturation_never_starves_control_and_pty_with_bounded_memory() {
        // Small underlying duplex pipe forces real backpressure across the transport.
        let (a, b) = tokio::io::duplex(32 * 1024);
        let client_cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 64 * 1024,
            max_open_streams: 32,
            bulk_chunk_bytes: 8 * 1024,
            close_drain_timeout: Duration::from_millis(500),
        };
        let server_cfg = MuxConfig {
            role: MuxRole::Server,
            ..client_cfg
        };
        let client = Arc::new(StreamMux::with_config(a, client_cfg));
        let server = Arc::new(StreamMux::with_config(b, server_cfg));

        let bulk_total_bytes: usize = 2 * 1024 * 1024; // 2 MiB continuous SFTP load
        let control_rounds: u64 = 25;
        let pty_rounds: usize = 40;

        let server_task = {
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let mut tasks = Vec::new();
                for _ in 0..3 {
                    let stream = server.accept_stream().await.expect("accept stream");
                    tasks.push(tokio::spawn(async move {
                        match stream.channel() {
                            ChannelKind::WorkstationStream => {
                                let mut received = 0usize;
                                let mut checksum: u64 = 0;
                                while let Some(chunk) = stream.recv().await.unwrap() {
                                    for byte in &chunk {
                                        checksum = checksum.wrapping_add(u64::from(*byte));
                                    }
                                    received += chunk.len();
                                    // Mild pacing to keep the bulk window continuously saturated.
                                    if received.is_multiple_of(64 * 1024) {
                                        tokio::task::yield_now().await;
                                    }
                                }
                                stream
                                    .send(Bytes::copy_from_slice(&checksum.to_be_bytes()))
                                    .await
                                    .unwrap();
                                stream.finish().await.unwrap();
                                received
                            }
                            ChannelKind::Control => {
                                while let Some(env) = stream.recv_control().await.unwrap() {
                                    let reply = ControlEnvelope::new(
                                        env.id,
                                        ControlMessage::BarrierAck {
                                            session_id: "stress".to_string(),
                                            seq: env.id,
                                        },
                                    );
                                    stream.send_control(&reply).await.unwrap();
                                }
                                stream.finish().await.unwrap();
                                0
                            }
                            ChannelKind::Pty => {
                                while let Some(chunk) = stream.recv().await.unwrap() {
                                    stream.send(chunk).await.unwrap();
                                }
                                stream.finish().await.unwrap();
                                0
                            }
                            other => panic!("unexpected channel {other:?}"),
                        }
                    }));
                }

                let mut bulk_received = 0usize;
                for handle in tasks {
                    bulk_received += handle.await.unwrap();
                }
                bulk_received
            })
        };

        let bulk_stream = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();
        let control_stream = client.open_stream(ChannelKind::Control).await.unwrap();
        let pty_stream = client.open_stream(ChannelKind::Pty).await.unwrap();

        let (bulk_reader, bulk_writer) = bulk_stream.split();
        let bulk_done = Arc::new(AtomicBool::new(false));
        let bulk_done_flag = Arc::clone(&bulk_done);

        // Continuously blast 2 MiB on WorkstationStream.
        let bulk_sender = tokio::spawn(async move {
            let chunk = Bytes::from(vec![0x5Au8; 64 * 1024]);
            let mut sent = 0usize;
            while sent < bulk_total_bytes {
                let n = (bulk_total_bytes - sent).min(chunk.len());
                bulk_writer.send(chunk.slice(0..n)).await.unwrap();
                sent += n;
            }
            bulk_writer.finish().await.unwrap();
            bulk_done_flag.store(true, Ordering::SeqCst);
        });

        // Simultaneously run Control and Pty roundtrips while WorkstationStream is saturated.
        let control_client = tokio::spawn(async move {
            let mut max_rtt = Duration::ZERO;
            for seq in 1..=control_rounds {
                let start = Instant::now();
                let req = ControlEnvelope::new(
                    seq,
                    ControlMessage::WorkstationBarrier {
                        session_id: "stress".to_string(),
                        phase: BarrierPhase::PreDrain,
                        changed_paths: vec![format!("file_{seq}.rs")],
                        overflow_subtree: None,
                    },
                );
                control_stream.send_control(&req).await.unwrap();
                let resp = control_stream.recv_control().await.unwrap().unwrap();
                assert_eq!(resp.id, seq);
                max_rtt = max_rtt.max(start.elapsed());
            }
            control_stream.finish().await.unwrap();
            assert_eq!(control_stream.recv().await.unwrap(), None);
            max_rtt
        });

        let pty_client = tokio::spawn(async move {
            let mut max_rtt = Duration::ZERO;
            for i in 0..pty_rounds {
                let start = Instant::now();
                let payload = Bytes::from(format!("keystroke-{i:03}"));
                pty_stream.send(payload.clone()).await.unwrap();
                let echoed = pty_stream.recv().await.unwrap().unwrap();
                assert_eq!(echoed, payload);
                max_rtt = max_rtt.max(start.elapsed());
            }
            pty_stream.finish().await.unwrap();
            assert_eq!(pty_stream.recv().await.unwrap(), None);
            max_rtt
        });

        let control_max_rtt = control_client.await.unwrap();
        let pty_max_rtt = pty_client.await.unwrap();

        // Both interactive channels must stay responsive (well under 500ms even on loaded CI).
        assert!(
            control_max_rtt < Duration::from_millis(500),
            "control RTT starved under bulk load: {control_max_rtt:?}"
        );
        assert!(
            pty_max_rtt < Duration::from_millis(500),
            "pty RTT starved under bulk load: {pty_max_rtt:?}"
        );

        bulk_sender.await.unwrap();
        let checksum_bytes = bulk_reader.recv().await.unwrap().unwrap();
        assert_eq!(checksum_bytes.len(), 8);
        let received_checksum = u64::from_be_bytes(checksum_bytes.as_ref().try_into().unwrap());
        let expected_checksum = (bulk_total_bytes as u64).wrapping_mul(0x5A);
        assert_eq!(received_checksum, expected_checksum);
        assert_eq!(bulk_reader.recv().await.unwrap(), None);

        let bulk_received = server_task.await.unwrap();
        assert_eq!(bulk_received, bulk_total_bytes);

        let client_metrics = client.metrics();
        let server_metrics = server.metrics();
        assert!(client_metrics.high_priority_frames_sent >= control_rounds + pty_rounds as u64);
        assert!(client_metrics.bulk_priority_frames_sent >= (bulk_total_bytes / 8192) as u64);
        assert!(server_metrics.window_updates_sent > 0);
        assert!(client_metrics.window_updates_received > 0);
        assert_eq!(server_metrics.flow_control_violations, 0);

        // Peak buffered recv memory on server must never exceed active_streams * stream_window.
        let max_allowed_buffered = 3 * server_cfg.stream_window_bytes;
        assert!(
            server_metrics.peak_buffered_recv_bytes <= max_allowed_buffered,
            "server peak buffered {} exceeded bound {}",
            server_metrics.peak_buffered_recv_bytes,
            max_allowed_buffered
        );
        assert_eq!(server_metrics.current_buffered_recv_bytes, 0);

        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn cancellation_aborts_target_stream_and_preserves_siblings() {
        let (a, b) = tokio::io::duplex(32 * 1024);
        let cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 16 * 1024,
            max_open_streams: 4,
            bulk_chunk_bytes: 4 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = StreamMux::with_config(a, cfg);
        let server = StreamMux::with_config(
            b,
            MuxConfig {
                role: MuxRole::Server,
                ..cfg
            },
        );

        let doomed = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();
        let survivor = client.open_stream(ChannelKind::Control).await.unwrap();

        let s_a = server.accept_stream().await.unwrap();
        let s_b = server.accept_stream().await.unwrap();
        let (srv_doomed, srv_survivor) = if s_a.id() == doomed.id() {
            (s_a, s_b)
        } else {
            assert_eq!(s_b.id(), doomed.id());
            (s_b, s_a)
        };

        // Fill doomed stream's window so the sender blocks on flow control.
        doomed.send(vec![0x11u8; 16 * 1024]).await.unwrap();
        let doomed_id = doomed.id();

        let blocked_sender = tokio::spawn(async move { doomed.send(vec![0x22u8; 8 * 1024]).await });
        tokio::time::sleep(Duration::from_millis(20)).await;

        client.cancel_stream(doomed_id).await.unwrap();

        let send_err = blocked_sender.await.unwrap().unwrap_err();
        assert!(matches!(send_err, ProtocolError::StreamCancelled(id) if id == doomed_id));

        // Server side observes cancellation cleanly.
        let mut saw_cancel = false;
        for _ in 0..8 {
            match srv_doomed.recv().await {
                Ok(Some(_)) => continue,
                Err(ProtocolError::StreamCancelled(id)) if id == doomed_id => {
                    saw_cancel = true;
                    break;
                }
                other => panic!("unexpected result on cancelled stream: {other:?}"),
            }
        }
        assert!(saw_cancel);

        // Sibling stream stays completely healthy.
        survivor
            .send(Bytes::from_static(b"still-alive"))
            .await
            .unwrap();
        assert_eq!(
            srv_survivor.recv().await.unwrap(),
            Some(Bytes::from_static(b"still-alive"))
        );
        survivor.finish().await.unwrap();
        assert_eq!(srv_survivor.recv().await.unwrap(), None);

        assert!(client.metrics().streams_cancelled >= 1);
        assert!(server.metrics().streams_cancelled >= 1);

        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn enforces_max_open_streams_and_rejects_window_overflow_attack() {
        let (a, b) = tokio::io::duplex(32 * 1024);
        let client_cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 8 * 1024,
            max_open_streams: 2,
            bulk_chunk_bytes: 2 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = StreamMux::with_config(a, client_cfg);
        let server = StreamMux::with_config(
            b,
            MuxConfig {
                role: MuxRole::Server,
                ..client_cfg
            },
        );

        let s1 = client.open_stream(ChannelKind::Control).await.unwrap();
        let s2 = client.open_stream(ChannelKind::Pty).await.unwrap();
        let err = client
            .open_stream(ChannelKind::Exec)
            .await
            .err()
            .expect("3rd stream must fail");
        assert!(matches!(err, ProtocolError::TooManyStreams { max: 2 }));

        // Cancelling one frees a slot.
        s1.cancel().await.unwrap();
        let s3 = client.open_stream(ChannelKind::Exec).await.unwrap();
        drop((s2, s3));
        client.close().await;
        server.close().await;

        // Adversarial raw peer exceeding advertised receive window is rejected fail-closed.
        let (mut raw_peer, server_io) = tokio::io::duplex(64 * 1024);
        let server_cfg = MuxConfig {
            role: MuxRole::Server,
            stream_window_bytes: 4 * 1024,
            max_open_streams: 8,
            bulk_chunk_bytes: 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let server = StreamMux::with_config(server_io, server_cfg);

        // Open stream 1 with legacy empty payload, verify server advertises its
        // 4 KiB receive window via OPEN|ACK, then send 8 KiB (> 4 KiB window).
        let open = Frame::empty(ChannelKind::WorkstationStream, FrameFlags::OPEN, 1, 0);
        write_frame(&mut raw_peer, &open).await.unwrap();
        let accepted = server.accept_stream().await.unwrap();

        let open_ack = read_frame(&mut raw_peer).await.unwrap();
        assert_eq!(open_ack.header.stream_id, 1);
        assert!(
            open_ack
                .header
                .flags
                .contains(FrameFlags::OPEN | FrameFlags::ACK)
        );
        assert_eq!(open_ack.payload.as_ref(), &(4 * 1024u32).to_be_bytes());

        let oversized_for_window = Frame {
            header: FrameHeader {
                version: PROTOCOL_VERSION,
                channel: ChannelKind::WorkstationStream,
                flags: FrameFlags::DATA,
                stream_id: 1,
                seq: 1,
                payload_len: 8 * 1024,
            },
            payload: Bytes::from(vec![0xFF; 8 * 1024]),
        };
        write_frame(&mut raw_peer, &oversized_for_window)
            .await
            .unwrap();

        let recv_err = accepted.recv().await.unwrap_err();
        assert!(matches!(
            recv_err,
            ProtocolError::FlowControlViolation { stream_id: 1, .. }
        ));
        assert_eq!(server.metrics().flow_control_violations, 1);
        assert_eq!(server.metrics().current_buffered_recv_bytes, 0);
        assert_eq!(server.metrics().peak_buffered_recv_bytes, 0);

        // Server must also send RST back to the misbehaving peer.
        let rst = read_frame(&mut raw_peer).await.unwrap();
        assert_eq!(rst.header.stream_id, 1);
        assert!(rst.header.flags.contains(FrameFlags::RST));

        server.close().await;
    }

    #[tokio::test]
    async fn dropped_receiver_stream_cancels_and_unblocks_flow_controlled_sender() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 8 * 1024,
            max_open_streams: 8,
            bulk_chunk_bytes: 4 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = StreamMux::with_config(a, cfg);
        let server = StreamMux::with_config(
            b,
            MuxConfig {
                role: MuxRole::Server,
                ..cfg
            },
        );

        // 1. Unsplit MuxStream dropped mid-transfer while sender is blocked (>1 window).
        let sender_stream = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();
        let stream_id = sender_stream.id();
        let receiver_stream = server.accept_stream().await.unwrap();
        assert_eq!(receiver_stream.id(), stream_id);

        // Fill >1 window so sender blocks on flow control waiting for WINDOW_UPDATE.
        let blocked_sender =
            tokio::spawn(async move { sender_stream.send(vec![0xABu8; 24 * 1024]).await });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !blocked_sender.is_finished(),
            "sender must be blocked on flow control before receiver drops"
        );

        let drop_time = Instant::now();
        drop(receiver_stream);

        let send_res = tokio::time::timeout(Duration::from_millis(200), blocked_sender)
            .await
            .expect("sender must unblock within 200ms after receiver drops stream")
            .expect("sender task panicked");
        assert!(
            matches!(send_res, Err(ProtocolError::StreamCancelled(id)) if id == stream_id),
            "expected StreamCancelled({stream_id}), got {send_res:?}"
        );
        assert!(drop_time.elapsed() < Duration::from_millis(200));
        assert_eq!(server.metrics().active_streams, 0);
        assert_eq!(server.metrics().current_buffered_recv_bytes, 0);
        assert_eq!(client.metrics().active_streams, 0);

        // 2. Split MuxStreamReader dropped mid-transfer while writer half stays alive.
        let sender_stream2 = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();
        let stream_id2 = sender_stream2.id();
        let (recv_half, _write_half) = server.accept_stream().await.unwrap().split();

        let blocked_sender2 =
            tokio::spawn(async move { sender_stream2.send(vec![0xCDu8; 24 * 1024]).await });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!blocked_sender2.is_finished());

        drop(recv_half);

        let send_res2 = tokio::time::timeout(Duration::from_millis(200), blocked_sender2)
            .await
            .expect("sender must unblock within 200ms after recv half drops")
            .expect("sender2 task panicked");
        assert!(
            matches!(send_res2, Err(ProtocolError::StreamCancelled(id)) if id == stream_id2),
            "expected StreamCancelled({stream_id2}), got {send_res2:?}"
        );
        drop(_write_half);

        // 3. Explicit finish() still preserves clean half-close for inbound reads.
        let half_client = client.open_stream(ChannelKind::Exec).await.unwrap();
        let half_server = server.accept_stream().await.unwrap();
        half_client
            .send(Bytes::from_static(b"request-body"))
            .await
            .unwrap();
        half_client.finish().await.unwrap();
        assert_eq!(
            half_server.recv().await.unwrap(),
            Some(Bytes::from_static(b"request-body"))
        );
        assert_eq!(half_server.recv().await.unwrap(), None);
        half_server
            .send(Bytes::from_static(b"response-after-half-close"))
            .await
            .unwrap();
        half_server.finish().await.unwrap();
        assert_eq!(
            half_client.recv().await.unwrap(),
            Some(Bytes::from_static(b"response-after-half-close"))
        );
        assert_eq!(half_client.recv().await.unwrap(), None);
        drop((half_client, half_server));

        assert_eq!(client.metrics().active_streams, 0);
        assert_eq!(server.metrics().active_streams, 0);

        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn scheduler_three_tier_fairness_guarantees_bounded_progress() {
        // Deterministic sustained 3-tier saturation test on SchedulerState:
        // keep High, Normal, and Bulk continuously populated before every pop.
        let mut sched = SchedulerState::default();
        let mut seq = 0u64;
        let mut high_count = 0usize;
        let mut normal_count = 0usize;
        let mut bulk_count = 0usize;
        let mut gap_high = 0usize;
        let mut gap_normal = 0usize;
        let mut gap_bulk = 0usize;
        let mut max_gap_high = 0usize;
        let mut max_gap_normal = 0usize;
        let mut max_gap_bulk = 0usize;

        for _ in 0..340 {
            if sched.high.is_empty() {
                seq += 1;
                sched
                    .high
                    .push(Frame::empty(ChannelKind::Pty, FrameFlags::DATA, 1, seq));
            }
            if sched.normal.is_empty() {
                seq += 1;
                sched
                    .normal
                    .push(Frame::empty(ChannelKind::Exec, FrameFlags::DATA, 3, seq));
            }
            if sched.bulk.is_empty() {
                seq += 1;
                sched.bulk.push(Frame::empty(
                    ChannelKind::WorkstationStream,
                    FrameFlags::DATA,
                    5,
                    seq,
                ));
            }

            let (tier, _frame) = sched.pop_next().expect("non-empty scheduler");
            match tier {
                OutboundTier::High => {
                    high_count += 1;
                    gap_high = 0;
                    gap_normal += 1;
                    gap_bulk += 1;
                }
                OutboundTier::Normal => {
                    normal_count += 1;
                    gap_normal = 0;
                    gap_high += 1;
                    gap_bulk += 1;
                }
                OutboundTier::Bulk => {
                    bulk_count += 1;
                    gap_bulk = 0;
                    gap_high += 1;
                    gap_normal += 1;
                }
                OutboundTier::Urgent => panic!("unexpected urgent frame"),
            }
            max_gap_high = max_gap_high.max(gap_high);
            max_gap_normal = max_gap_normal.max(gap_normal);
            max_gap_bulk = max_gap_bulk.max(gap_bulk);
        }

        assert!(
            high_count > normal_count && normal_count > bulk_count && bulk_count > 0,
            "expected strict priority ordering High > Normal > Bulk > 0, got high={high_count}, normal={normal_count}, bulk={bulk_count}"
        );
        assert!(
            max_gap_high <= 2,
            "High wait gap exceeded bound: {max_gap_high}"
        );
        assert!(
            max_gap_normal <= usize::from(NORMAL_ANTI_STARVATION_QUANTUM),
            "Normal wait gap exceeded bound: {max_gap_normal}"
        );
        assert!(
            max_gap_bulk <= usize::from(BULK_ANTI_STARVATION_QUANTUM) + 1,
            "Bulk wait gap exceeded bound: {max_gap_bulk}"
        );

        // End-to-end StreamMux check with High (Pty), Normal (Exec), and Bulk
        // (WorkstationStream) all transferring simultaneously.
        let (a, b) = tokio::io::duplex(32 * 1024);
        let cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 16 * 1024,
            max_open_streams: 16,
            bulk_chunk_bytes: 2 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = Arc::new(StreamMux::with_config(a, cfg));
        let server = Arc::new(StreamMux::with_config(
            b,
            MuxConfig {
                role: MuxRole::Server,
                ..cfg
            },
        ));

        let server_drain = {
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let mut tasks = Vec::new();
                for _ in 0..3 {
                    let s = server.accept_stream().await.unwrap();
                    tasks.push(tokio::spawn(async move {
                        let mut total = 0usize;
                        while let Some(chunk) = s.recv().await.unwrap() {
                            total += chunk.len();
                        }
                        s.finish().await.unwrap();
                        (s.channel(), total)
                    }));
                }
                let mut totals = HashMap::new();
                for t in tasks {
                    let (ch, total) = t.await.unwrap();
                    totals.insert(ch, total);
                }
                totals
            })
        };

        let high_s = client.open_stream(ChannelKind::Pty).await.unwrap();
        let normal_s = client.open_stream(ChannelKind::Exec).await.unwrap();
        let bulk_s = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();

        let send_high = tokio::spawn(async move {
            for _ in 0..64 {
                high_s.send(vec![1u8; 512]).await.unwrap();
            }
            high_s.finish().await.unwrap();
            assert_eq!(high_s.recv().await.unwrap(), None);
        });
        let send_normal = tokio::spawn(async move {
            for _ in 0..64 {
                normal_s.send(vec![2u8; 1024]).await.unwrap();
            }
            normal_s.finish().await.unwrap();
            assert_eq!(normal_s.recv().await.unwrap(), None);
        });
        let send_bulk = tokio::spawn(async move {
            for _ in 0..64 {
                bulk_s.send(vec![3u8; 2048]).await.unwrap();
            }
            bulk_s.finish().await.unwrap();
            assert_eq!(bulk_s.recv().await.unwrap(), None);
        });

        let totals = tokio::time::timeout(Duration::from_secs(5), async {
            send_high.await.unwrap();
            send_normal.await.unwrap();
            send_bulk.await.unwrap();
            server_drain.await.unwrap()
        })
        .await
        .expect("3-tier transfer must finish without starvation");

        assert_eq!(totals.get(&ChannelKind::Pty), Some(&(64 * 512)));
        assert_eq!(totals.get(&ChannelKind::Exec), Some(&(64 * 1024)));
        assert_eq!(
            totals.get(&ChannelKind::WorkstationStream),
            Some(&(64 * 2048))
        );
        let m = client.metrics();
        assert!(m.high_priority_frames_sent >= 64);
        assert!(m.normal_priority_frames_sent >= 64);
        assert!(m.bulk_priority_frames_sent >= 64);

        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn mismatched_stream_windows_negotiate_cleanly_both_directions() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let client_cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 32 * 1024,
            max_open_streams: 16,
            bulk_chunk_bytes: 16 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let server_cfg = MuxConfig {
            role: MuxRole::Server,
            stream_window_bytes: 8 * 1024,
            max_open_streams: 16,
            bulk_chunk_bytes: 4 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = StreamMux::with_config(a, client_cfg);
        let server = StreamMux::with_config(b, server_cfg);

        let total_bytes = 64 * 1024usize;
        let client_payload: Vec<u8> = (0..total_bytes).map(|i| (i % 251) as u8).collect();
        let server_payload: Vec<u8> = (0..total_bytes)
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();

        // 1. Client (32 KiB) opens stream to Server (8 KiB); both send 64 KiB concurrently.
        let c_stream = client.open_stream(ChannelKind::Exec).await.unwrap();
        let s_stream = server.accept_stream().await.unwrap();

        let (c_r, c_w) = c_stream.split();
        let (s_r, s_w) = s_stream.split();

        let c_tx_data = client_payload.clone();
        let s_tx_data = server_payload.clone();

        let c_send = tokio::spawn(async move {
            c_w.send(c_tx_data).await.unwrap();
            c_w.finish().await.unwrap();
        });
        let s_send = tokio::spawn(async move {
            s_w.send(s_tx_data).await.unwrap();
            s_w.finish().await.unwrap();
        });
        let c_recv = tokio::spawn(async move {
            let mut out = Vec::with_capacity(total_bytes);
            while let Some(chunk) = c_r.recv().await.unwrap() {
                out.extend_from_slice(&chunk);
            }
            out
        });
        let s_recv = tokio::spawn(async move {
            let mut out = Vec::with_capacity(total_bytes);
            while let Some(chunk) = s_r.recv().await.unwrap() {
                out.extend_from_slice(&chunk);
            }
            out
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            c_send.await.unwrap();
            s_send.await.unwrap();
            assert_eq!(c_recv.await.unwrap(), server_payload);
            assert_eq!(s_recv.await.unwrap(), client_payload);
        })
        .await
        .expect("client-opened mismatched-window transfer must complete");

        // 2. Server (8 KiB) opens stream to Client (32 KiB); both send 64 KiB concurrently.
        let s_stream2 = server
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();
        let c_stream2 = client.accept_stream().await.unwrap();

        let (c_r2, c_w2) = c_stream2.split();
        let (s_r2, s_w2) = s_stream2.split();

        let c_tx_data2 = client_payload.clone();
        let s_tx_data2 = server_payload.clone();

        let c_send2 = tokio::spawn(async move {
            c_w2.send(c_tx_data2).await.unwrap();
            c_w2.finish().await.unwrap();
        });
        let s_send2 = tokio::spawn(async move {
            s_w2.send(s_tx_data2).await.unwrap();
            s_w2.finish().await.unwrap();
        });
        let c_recv2 = tokio::spawn(async move {
            let mut out = Vec::with_capacity(total_bytes);
            while let Some(chunk) = c_r2.recv().await.unwrap() {
                out.extend_from_slice(&chunk);
            }
            out
        });
        let s_recv2 = tokio::spawn(async move {
            let mut out = Vec::with_capacity(total_bytes);
            while let Some(chunk) = s_r2.recv().await.unwrap() {
                out.extend_from_slice(&chunk);
            }
            out
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            c_send2.await.unwrap();
            s_send2.await.unwrap();
            assert_eq!(c_recv2.await.unwrap(), server_payload);
            assert_eq!(s_recv2.await.unwrap(), client_payload);
        })
        .await
        .expect("server-opened mismatched-window transfer must complete");

        // 3. Atomic send_message respects peer's advertised window (fails cleanly if too big,
        //    succeeds when peer window is larger than local window).
        let c_msg = client.open_stream(ChannelKind::Control).await.unwrap();
        let s_msg = server.accept_stream().await.unwrap();

        let err = c_msg.send_message(vec![0xEE; 16 * 1024]).await.unwrap_err();
        assert!(matches!(err, ProtocolError::FlowControlViolation { .. }));

        let large_reply = Bytes::from(vec![0x77; 16 * 1024]);
        s_msg.send_message(large_reply.clone()).await.unwrap();
        assert_eq!(c_msg.recv().await.unwrap(), Some(large_reply));
        c_msg.finish().await.unwrap();
        s_msg.finish().await.unwrap();
        assert_eq!(c_msg.recv().await.unwrap(), None);
        assert_eq!(s_msg.recv().await.unwrap(), None);
        drop((c_msg, s_msg));

        let cm = client.metrics();
        let sm = server.metrics();
        assert_eq!(cm.flow_control_violations, 0);
        assert_eq!(sm.flow_control_violations, 0);
        assert_eq!(cm.streams_reset, 0);
        assert_eq!(sm.streams_reset, 0);
        assert!(
            sm.peak_buffered_recv_bytes <= server_cfg.stream_window_bytes,
            "server peak buffered {} exceeded its 8 KiB window",
            sm.peak_buffered_recv_bytes
        );
        assert_eq!(cm.current_buffered_recv_bytes, 0);
        assert_eq!(sm.current_buffered_recv_bytes, 0);
        assert_eq!(cm.active_streams, 0);
        assert_eq!(sm.active_streams, 0);

        client.close().await;
        server.close().await;
    }
}
