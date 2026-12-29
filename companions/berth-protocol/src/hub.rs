//! Multi-client session multiplexer hub over a single upstream Micro-VM [`StreamMux`].
//!
//! `berth-guestd` accepts a single host [`StreamMux`] transport per Micro-VM and
//! already isolates unlimited concurrent sessions inside that connection
//! (`CLONE_NEWNS` + `CLONE_NEWNET` + per-session PTY, `/workspace`, phantom
//! tmpfs, `/run/sys-state`, and reverse `ChannelKind::Gateway` streams).
//!
//! [`VmMuxHub`] sits inside the host VM daemon (`berth-vmhost` on Windows HCS
//! and `unix_vmhost` on macOS/Linux) and multiplexes `N` concurrent Berth CLI
//! processes onto that single upstream guest [`StreamMux`], speaking the exact
//! unmodified `BMUX` protocol on every client connection:
//! - Control envelopes are routed by `(upstream_req_id -> (client_id, client_req_id))`
//!   and `session_id -> SessionOwnership` with strict separation between
//!   correlated request->reply envelopes and unsolicited guest async events
//!   (`SessionExited`, `E_PHANTOM_RECOVERY_FAILED`, `__shutdown_ready__`).
//! - Bounded per-client FIFO control queues decouple the sole upstream control
//!   reader from stalled downstream clients so one slow client never blocks
//!   sibling clients.
//! - Auxiliary channels (`Pty`, `Exec`, `NetFrame`, `StatusPush`, `InboxPush`,
//!   `SessionSync`) enforce session ownership for every session-scoped bind
//!   frame and envelope while preserving legitimate VM-level recovery operations
//!   (`SessionSyncRequest` / `SessionSyncAck`).
//! - Guest-initiated reverse streams (`ChannelKind::Gateway`) inspect their
//!   initial `{"session_id": "..."}` bind frame and route strictly to the owning
//!   client.
//! - `ControlMessage::Shutdown` is refused with `E_VM_BUSY` while more than one
//!   client is connected; upstream EOF drains all buffered terminal control
//!   frames (including `__shutdown_ready__`) through per-client control writers
//!   before tearing down client multiplexers; abrupt client disconnects cancel
//!   ONLY that client's non-exited guest sessions and streams without disturbing
//!   sibling clients or dropping the upstream VM connection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::JoinHandle;

use crate::frame::{ChannelKind, ProtocolError};
use crate::messages::{ControlEnvelope, ControlMessage};
use crate::mux::{MuxConfig, MuxStream, MuxStreamReader, MuxStreamWriter, StreamMux};

/// Maximum concurrent client connections multiplexed onto one Micro-VM hub.
pub const MAX_HUB_CLIENTS: usize = 32;

/// Maximum genuinely in-flight reply-expecting control requests across the hub.
/// Excess requests fail fast with `E_TOO_MANY_PENDING_REQUESTS` instead of
/// silently evicting an unresolved `Hello` completion fence or `StartSession`.
const MAX_PENDING_REQUESTS: usize = 8192;

/// Maximum retained fire-and-forget control request correlations (for error
/// attribution before the next reply-expecting fence prunes completed entries).
const MAX_FIRE_AND_FORGET_PENDING: usize = 4096;

/// Bounded per-client FIFO control queue capacity isolating sibling clients from
/// a stalled downstream consumer.
const CLIENT_CONTROL_QUEUE_CAPACITY: usize = 256;

/// Maximum time a per-client control writer waits on a stalled client stream
/// before disconnecting ONLY that stalled client.
const CLIENT_CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded grace window for per-client control writers to flush terminal
/// envelopes (such as `__shutdown_ready__`) on upstream control EOF.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum bind header frame size for session-bound channels (`Pty`/`Exec`/`NetFrame`/`Gateway`).
const MAX_STREAM_BIND_BYTES: usize = 4096;

/// Timeout waiting for the initial `{"session_id": "..."}` frame on session-bound channels.
const STREAM_BIND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct StreamBindHeader {
    session_id: String,
}

const fn is_message_framed_channel(kind: ChannelKind) -> bool {
    matches!(
        kind,
        ChannelKind::Control
            | ChannelKind::NetFrame
            | ChannelKind::StatusPush
            | ChannelKind::InboxPush
            | ChannelKind::SessionSync
    )
}

const fn requires_session_bind_header(kind: ChannelKind) -> bool {
    matches!(
        kind,
        ChannelKind::Pty | ChannelKind::Exec | ChannelKind::NetFrame | ChannelKind::Gateway
    )
}

const fn is_envelope_aux_channel(kind: ChannelKind) -> bool {
    matches!(
        kind,
        ChannelKind::StatusPush | ChannelKind::InboxPush | ChannelKind::SessionSync
    )
}

/// Returns `true` for control requests that produce a 1:1 correlated reply on `Control`.
///
/// `SessionSyncRequest` can emit 0..N `SessionSyncChunk` envelopes with no terminal
/// reply, so it is tracked in the FIFO-pruned queue rather than `reply_pending_count`
/// to prevent permanent slot leaks while still preserving chunk correlation.
const fn control_request_expects_reply(msg: &ControlMessage) -> bool {
    matches!(
        msg,
        ControlMessage::Hello { .. }
            | ControlMessage::StartSession { .. }
            | ControlMessage::MountGrant { .. }
            | ControlMessage::RevokeGrant { .. }
            | ControlMessage::WorkstationBarrier { .. }
            | ControlMessage::InboxDeliver { .. }
            | ControlMessage::SeedHomeFileChunk { .. }
            | ControlMessage::Shutdown { .. }
    )
}

/// Returns `true` for guest-initiated asynchronous events whose envelope `id`
/// comes from `berth-guestd`'s independent event counter (`>= 1_000_000`) and
/// MUST NEVER collide with or consume pending client request correlations.
fn is_unsolicited_guest_event(msg: &ControlMessage) -> bool {
    match msg {
        ControlMessage::SessionExited { .. } => true,
        ControlMessage::SessionProjectionDrained { session_id, .. }
            if session_id == "__shutdown_ready__" =>
        {
            true
        }
        ControlMessage::Error { code, .. } if code == "E_PHANTOM_RECOVERY_FAILED" => true,
        _ => false,
    }
}

fn parse_stream_bind_session_id(frame: &[u8]) -> Option<String> {
    if frame.is_empty() || frame.len() > MAX_STREAM_BIND_BYTES {
        return None;
    }
    let parsed: StreamBindHeader = serde_json::from_slice(frame).ok()?;
    let sid = parsed.session_id.trim();
    if sid.is_empty() {
        return None;
    }
    Some(sid.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPhase {
    /// `StartSession` forwarded upstream; awaiting `SessionStarted` or `Error`.
    Starting { req_id: u64, prev_exited: bool },
    /// `SessionStarted` confirmed; session is live inside `berth-guestd`.
    Live,
    /// Owner disconnected; reserved until `CancelSession` ordering AND the
    /// session's authoritative terminal event have been consumed:
    /// - Established (`start_req_id == None && !start_failed`) sessions MUST wait
    ///   for `SessionExited` (even if `E_CANCEL_SESSION` arrives first!).
    /// - Disconnected `Starting` sessions whose `StartSession` reply returns `Error`
    ///   set `start_failed = true` and release once `E_CANCEL_SESSION` (or skipped
    ///   cancel) completes.
    Cancelling {
        cancel_sent: bool,
        exited_seen: bool,
        start_req_id: Option<u64>,
        start_failed: bool,
    },
    /// `SessionExited` observed; kept until client disconnects for post-exit drains.
    Exited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionOwnership {
    owner_client_id: u64,
    phase: SessionPhase,
}

struct PendingRequest {
    client_id: u64,
    client_req_id: u64,
    expects_reply: bool,
    /// `true` ONLY when this pending entry originated from `ControlMessage::SessionSyncRequest`
    /// so unsolicited `SessionSyncChunk` frames emitted by `berth-guestd::replicate_final_deltas()`
    /// (with `id >= 1_000_000`) can NEVER match an unrelated pending request.
    is_sync_request: bool,
    /// When this request was a `StartSession`, stores its `session_id` so an
    /// `Error` reply rolls back ONLY the provisional `Starting { req_id }` reservation.
    start_session_id: Option<String>,
}

struct ClientSlot {
    mux: Arc<StreamMux>,
    control_tx: Option<mpsc::Sender<ControlEnvelope>>,
    control_writer_task: Option<JoinHandle<()>>,
    /// Sessions owned by this client (kept until client disconnects so late
    /// post-exit frames/drains still route cleanly).
    owned_sessions: HashSet<String>,
    /// Upstream stream IDs currently bridged for this client, cancelled on drop.
    upstream_stream_ids: HashSet<u32>,
    /// Background stream tasks owned by this client (finished handles reaped lazily).
    tasks: Vec<JoinHandle<()>>,
}

struct HubState {
    clients: HashMap<u64, ClientSlot>,
    /// Number of clients whose admission has been reserved (e.g. before sending
    /// `StreamReady`) and not yet committed into `clients` or dropped.
    reserved_clients: usize,
    sessions: HashMap<String, SessionOwnership>,
    /// Tracks hub-initiated `CancelSession` upstream request IDs (`cancel_id -> session_id`)
    /// so `E_CANCEL_SESSION` replies release `Cancelling` ONLY for confirmed failed starts
    /// (never releasing an established session that still has a delayed `SessionExited` in flight).
    cancelling_reqs: HashMap<u64, String>,
    /// Tracks disconnected `Starting` sessions' original `StartSession` upstream request IDs
    /// (`start_req_id -> session_id`) so we can distinguish confirmed start failures (`Error`)
    /// from established sessions (`SessionStarted`).
    cancelling_start_reqs: HashMap<u64, String>,
    pending_requests: HashMap<u64, PendingRequest>,
    reply_pending_count: usize,
    fire_and_forget_order: VecDeque<u64>,
    fire_and_forget_count: usize,
    shutdown_owner: Option<u64>,
    shutting_down: bool,
    control_reader_started: bool,
    closed: bool,
    upstream_tasks: Vec<JoinHandle<()>>,
    reverse_tasks: Vec<JoinHandle<()>>,
}

impl HubState {
    fn new() -> Self {
        Self {
            clients: HashMap::new(),
            reserved_clients: 0,
            sessions: HashMap::new(),
            cancelling_reqs: HashMap::new(),
            cancelling_start_reqs: HashMap::new(),
            pending_requests: HashMap::new(),
            reply_pending_count: 0,
            fire_and_forget_order: VecDeque::new(),
            fire_and_forget_count: 0,
            shutdown_owner: None,
            shutting_down: false,
            control_reader_started: false,
            closed: false,
            upstream_tasks: Vec::new(),
            reverse_tasks: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_record_pending(
        &mut self,
        upstream_id: u64,
        client_id: u64,
        client_req_id: u64,
        expects_reply: bool,
        is_sync_request: bool,
        start_session_id: Option<String>,
    ) -> Result<(), ()> {
        if expects_reply {
            if self.reply_pending_count >= MAX_PENDING_REQUESTS {
                return Err(());
            }
            self.reply_pending_count += 1;
        } else {
            while self.fire_and_forget_count >= MAX_FIRE_AND_FORGET_PENDING {
                let Some(oldest) = self.fire_and_forget_order.pop_front() else {
                    break;
                };
                if let Some(removed) = self.pending_requests.remove(&oldest) {
                    if removed.expects_reply {
                        self.reply_pending_count = self.reply_pending_count.saturating_sub(1);
                    } else {
                        self.fire_and_forget_count = self.fire_and_forget_count.saturating_sub(1);
                    }
                }
            }
            self.fire_and_forget_order.push_back(upstream_id);
            self.fire_and_forget_count += 1;
        }
        self.pending_requests.insert(
            upstream_id,
            PendingRequest {
                client_id,
                client_req_id,
                expects_reply,
                is_sync_request,
                start_session_id,
            },
        );
        Ok(())
    }

    fn remove_pending(&mut self, upstream_id: u64) -> Option<PendingRequest> {
        let removed = self.pending_requests.remove(&upstream_id)?;
        if removed.expects_reply {
            self.reply_pending_count = self.reply_pending_count.saturating_sub(1);
        } else {
            self.fire_and_forget_count = self.fire_and_forget_count.saturating_sub(1);
        }
        Some(removed)
    }

    /// Because `berth-guestd` processes `Control` envelopes strictly FIFO, any
    /// reply for `completed_up_id` proves every earlier fire-and-forget request
    /// (`!expects_reply && id < completed_up_id`) succeeded silently and can be
    /// pruned cleanly without ever touching unresolved reply-expecting entries.
    fn prune_completed_fire_and_forget_before(&mut self, completed_up_id: u64) {
        while let Some(&front_id) = self.fire_and_forget_order.front() {
            if front_id >= completed_up_id {
                break;
            }
            self.fire_and_forget_order.pop_front();
            if let Some(removed) = self.pending_requests.remove(&front_id) {
                if removed.expects_reply {
                    self.reply_pending_count = self.reply_pending_count.saturating_sub(1);
                } else {
                    self.fire_and_forget_count = self.fire_and_forget_count.saturating_sub(1);
                }
            }
        }
    }

    fn remove_pending_for_client(&mut self, client_id: u64) {
        let mut removed_reply = 0usize;
        let mut removed_ff = 0usize;
        self.pending_requests.retain(|_, p| {
            if p.client_id == client_id {
                if p.expects_reply {
                    removed_reply += 1;
                } else {
                    removed_ff += 1;
                }
                false
            } else {
                true
            }
        });
        self.reply_pending_count = self.reply_pending_count.saturating_sub(removed_reply);
        self.fire_and_forget_count = self.fire_and_forget_count.saturating_sub(removed_ff);
        if self.fire_and_forget_count == 0 {
            self.fire_and_forget_order.clear();
        } else {
            self.fire_and_forget_order
                .retain(|id| self.pending_requests.contains_key(id));
        }
    }

    fn is_session_owned_by(&self, session_id: &str, client_id: u64) -> bool {
        self.sessions.get(session_id).is_some_and(|o| {
            o.owner_client_id == client_id && !matches!(o.phase, SessionPhase::Cancelling { .. })
        })
    }
}

/// RAII admission reservation for a pending [`VmMuxHub`] client.
///
/// Daemons call [`VmMuxHub::reserve_client`] atomically BEFORE writing
/// `StreamReady` so a concurrent client cannot initiate graceful `Shutdown`
/// in the `StreamReady` -> `serve_reserved_client` window. If the handshake
/// fails before [`VmMuxHub::serve_reserved_client`] commits the slot, dropping
/// this guard automatically releases the reservation.
pub struct HubAdmissionGuard {
    hub: Arc<VmMuxHub>,
    committed: AtomicBool,
}

impl Drop for HubAdmissionGuard {
    fn drop(&mut self) {
        if !self.committed.swap(true, Ordering::AcqRel) {
            let mut st = self.hub.state.lock().unwrap_or_else(|e| e.into_inner());
            st.reserved_clients = st.reserved_clients.saturating_sub(1);
            self.hub
                .active_clients
                .store(st.clients.len() + st.reserved_clients, Ordering::Release);
        }
    }
}

/// Multi-client session multiplexer wrapping ONE upstream guest [`StreamMux`].
pub struct VmMuxHub {
    upstream: Arc<StreamMux>,
    upstream_control: AsyncMutex<Option<Arc<MuxStreamWriter>>>,
    upstream_started: AsyncMutex<bool>,
    state: StdMutex<HubState>,
    next_client_id: AtomicU64,
    next_upstream_req_id: AtomicU64,
    active_clients: AtomicUsize,
    upstream_closed: AtomicBool,
    upstream_closed_notify: Notify,
}

impl VmMuxHub {
    /// Creates a new hub over an already-connected client-role upstream [`StreamMux`].
    #[must_use]
    pub fn new(upstream: StreamMux) -> Arc<Self> {
        Self::from_arc(Arc::new(upstream))
    }

    /// Creates a new hub over a shared `Arc<StreamMux>`.
    #[must_use]
    pub fn from_arc(upstream: Arc<StreamMux>) -> Arc<Self> {
        Arc::new(Self {
            upstream,
            upstream_control: AsyncMutex::new(None),
            upstream_started: AsyncMutex::new(false),
            state: StdMutex::new(HubState::new()),
            next_client_id: AtomicU64::new(1),
            next_upstream_req_id: AtomicU64::new(1),
            active_clients: AtomicUsize::new(0),
            upstream_closed: AtomicBool::new(false),
            upstream_closed_notify: Notify::new(),
        })
    }

    /// Test helper allowing tests to jump the upstream request ID allocator to a
    /// specific starting value (e.g., `1_000_000` to exercise overlap with
    /// `berth-guestd`'s unsolicited event ID space).
    #[cfg(test)]
    fn set_next_upstream_req_id_for_test(&self, next_id: u64) {
        self.next_upstream_req_id.store(next_id, Ordering::SeqCst);
    }

    /// Returns the number of currently attached client connections.
    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_clients.load(Ordering::Acquire)
    }

    /// Returns `true` if the upstream guest transport or hub has closed.
    #[must_use]
    pub fn is_upstream_closed(&self) -> bool {
        self.upstream_closed.load(Ordering::Acquire) || self.upstream.is_closed()
    }

    /// Returns `true` ONLY when the upstream control reader has finished
    /// draining all buffered terminal envelopes (such as `__shutdown_ready__`)
    /// AND zero active or reserved clients remain attached, making it safe for
    /// a daemon to close and replace this hub slot without interrupting
    /// in-flight terminal delivery.
    #[must_use]
    pub fn is_drained_and_idle(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let drained = st.closed
            || self.upstream_closed.load(Ordering::Acquire)
            || (!st.control_reader_started && self.upstream.is_closed());
        drained && st.clients.is_empty() && st.reserved_clients == 0
    }

    /// Returns `true` if a sole client is currently executing graceful VM `Shutdown`.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shutting_down
    }

    /// Closes the hub, all attached clients, and the underlying upstream [`StreamMux`].
    pub async fn close(&self) {
        self.mark_upstream_closed();
        let (client_muxes, upstream_tasks, reverse_tasks, client_tasks) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            st.reserved_clients = 0;
            let mut muxes = Vec::with_capacity(st.clients.len());
            let mut c_tasks = Vec::new();
            for (_, mut slot) in st.clients.drain() {
                slot.control_tx.take();
                if let Some(wt) = slot.control_writer_task.take() {
                    c_tasks.push(wt);
                }
                muxes.push(slot.mux);
                c_tasks.append(&mut slot.tasks);
            }
            st.sessions.clear();
            st.cancelling_reqs.clear();
            st.cancelling_start_reqs.clear();
            st.pending_requests.clear();
            st.reply_pending_count = 0;
            st.fire_and_forget_order.clear();
            st.fire_and_forget_count = 0;
            st.shutdown_owner = None;
            let u_tasks = std::mem::take(&mut st.upstream_tasks);
            let r_tasks = std::mem::take(&mut st.reverse_tasks);
            (muxes, u_tasks, r_tasks, c_tasks)
        };
        self.active_clients.store(0, Ordering::Release);
        // Drain client multiplexers BEFORE aborting client stream tasks so
        // `StreamHandle::drop` does not cancel and purge in-flight outbound frames.
        for mux in client_muxes {
            mux.close().await;
        }
        for task in client_tasks {
            task.abort();
        }
        for task in reverse_tasks {
            task.abort();
        }
        for task in upstream_tasks {
            task.abort();
        }
        // Round 15 P1-2: Close the upstream StreamMux FIRST so any blocked
        // flow-controlled write holding `upstream_control.lock()` (e.g. inside
        // `cleanup_client`) immediately wakes with `MuxClosed` and releases
        // the mutex before we clear `upstream_control`!
        self.upstream.close().await;
        *self.upstream_control.lock().await = None;
    }

    /// Reserves one client admission slot atomically BEFORE acknowledging
    /// `StreamReady`, blocking concurrent graceful `Shutdown` until the
    /// reservation is committed via [`Self::serve_reserved_client`] or dropped.
    pub fn reserve_client(self: &Arc<Self>) -> Result<HubAdmissionGuard, ProtocolError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed || st.shutting_down || self.is_upstream_closed() {
            return Err(ProtocolError::MuxClosed);
        }
        let total = st.clients.len() + st.reserved_clients;
        if total >= MAX_HUB_CLIENTS {
            return Err(ProtocolError::TooManyStreams {
                max: MAX_HUB_CLIENTS,
            });
        }
        st.reserved_clients += 1;
        self.active_clients
            .store(st.clients.len() + st.reserved_clients, Ordering::Release);
        Ok(HubAdmissionGuard {
            hub: Arc::clone(self),
            committed: AtomicBool::new(false),
        })
    }

    /// Attaches one client transport (`AsyncRead + AsyncWrite`), serving it as a
    /// server-role [`StreamMux`] multiplexed onto the shared upstream VM transport.
    pub async fn serve_client<T>(self: &Arc<Self>, client_io: T) -> Result<(), ProtocolError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let reservation = self.reserve_client()?;
        self.serve_reserved_client(reservation, client_io).await
    }

    /// Serves a client transport using a slot previously reserved via
    /// [`Self::reserve_client`], atomically converting the reservation into a
    /// registered client with zero admission gap.
    pub async fn serve_reserved_client<T>(
        self: &Arc<Self>,
        reservation: HubAdmissionGuard,
        client_io: T,
    ) -> Result<(), ProtocolError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !Arc::ptr_eq(&reservation.hub, self) {
            return Err(ProtocolError::MuxClosed);
        }
        self.ensure_upstream_started().await?;

        let client_id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
        let client_mux = Arc::new(StreamMux::with_config(client_io, MuxConfig::server()));

        let admit_res = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let had_res = !reservation.committed.swap(true, Ordering::AcqRel);
            if had_res {
                st.reserved_clients = st.reserved_clients.saturating_sub(1);
            }
            if st.closed || st.shutting_down || self.is_upstream_closed() {
                self.active_clients
                    .store(st.clients.len() + st.reserved_clients, Ordering::Release);
                Err(ProtocolError::MuxClosed)
            } else {
                st.clients.insert(
                    client_id,
                    ClientSlot {
                        mux: Arc::clone(&client_mux),
                        control_tx: None,
                        control_writer_task: None,
                        owned_sessions: HashSet::new(),
                        upstream_stream_ids: HashSet::new(),
                        tasks: Vec::new(),
                    },
                );
                self.active_clients
                    .store(st.clients.len() + st.reserved_clients, Ordering::Release);
                Ok(())
            }
        };
        drop(reservation);
        if let Err(err) = admit_res {
            client_mux.close().await;
            return Err(err);
        }

        // Accept client-opened streams until either the client closes or upstream
        // control reader finishes draining terminal frames and marks closed.
        loop {
            // Register the `Notify` waiter BEFORE checking `upstream_closed` so a
            // concurrent `notify_waiters()` can never be missed by an idle client.
            let closed_fut = self.upstream_closed_notify.notified();
            tokio::pin!(closed_fut);
            closed_fut.as_mut().enable();
            if self.upstream_closed.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                biased;
                () = closed_fut => {
                    break;
                }
                maybe_stream = client_mux.accept_stream() => {
                    let Some(stream) = maybe_stream else {
                        break;
                    };
                    let hub = Arc::clone(self);
                    let handle = tokio::spawn(async move {
                        hub.handle_client_stream(client_id, stream).await;
                    });
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(slot) = st.clients.get_mut(&client_id) {
                        slot.tasks.retain(|h| !h.is_finished());
                        slot.tasks.push(handle);
                    } else {
                        handle.abort();
                    }
                }
            }
        }

        self.cleanup_client(client_id, &client_mux).await;
        Ok(())
    }

    async fn ensure_upstream_started(self: &Arc<Self>) -> Result<(), ProtocolError> {
        let mark_early_closed = || {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.control_reader_started {
                st.closed = true;
                drop(st);
                self.mark_upstream_closed();
            }
        };
        if self.is_upstream_closed() {
            mark_early_closed();
            return Err(ProtocolError::MuxClosed);
        }
        let mut started = self.upstream_started.lock().await;
        if *started {
            if self.is_upstream_closed() {
                return Err(ProtocolError::MuxClosed);
            }
            return Ok(());
        }

        let ctrl_stream = match self.upstream.open_stream(ChannelKind::Control).await {
            Ok(s) => s,
            Err(err) => {
                mark_early_closed();
                return Err(err);
            }
        };
        let (ctrl_reader, ctrl_writer) = ctrl_stream.split();
        *self.upstream_control.lock().await = Some(Arc::new(ctrl_writer));

        let hub_for_ctrl = Arc::clone(self);
        let ctrl_task = tokio::spawn(async move {
            hub_for_ctrl.run_upstream_control_reader(ctrl_reader).await;
        });

        let hub_for_rev = Arc::clone(self);
        let rev_task = tokio::spawn(async move {
            hub_for_rev.run_upstream_reverse_acceptor().await;
        });

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                ctrl_task.abort();
                rev_task.abort();
                return Err(ProtocolError::MuxClosed);
            }
            st.control_reader_started = true;
            st.upstream_tasks.push(ctrl_task);
            st.upstream_tasks.push(rev_task);
        }

        *started = true;
        Ok(())
    }

    fn mark_upstream_closed(&self) {
        if !self.upstream_closed.swap(true, Ordering::SeqCst) {
            self.upstream_closed_notify.notify_waiters();
        }
    }

    async fn run_upstream_control_reader(self: &Arc<Self>, reader: MuxStreamReader) {
        while let Ok(Some(env)) = reader.recv_control().await {
            self.route_upstream_control_envelope(env);
        }
        // Upstream control stream reached EOF AFTER draining all buffered frames
        // (including terminal `__shutdown_ready__`). Close all per-client control
        // queues so writer tasks flush queued envelopes and FIN cleanly BEFORE we
        // wake `serve_client` to close client multiplexers!
        let writer_tasks = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            let mut tasks = Vec::with_capacity(st.clients.len());
            for slot in st.clients.values_mut() {
                slot.control_tx.take();
                if let Some(wt) = slot.control_writer_task.take() {
                    tasks.push(wt);
                }
            }
            tasks
        };

        // Drain all client control writers CONCURRENTLY so one slow/stalled client
        // can never delay flushing a healthy sibling's terminal `__shutdown_ready__`.
        let drain_all = async {
            let mut set = tokio::task::JoinSet::new();
            for wt in writer_tasks {
                set.spawn(async move {
                    let _ = wt.await;
                });
            }
            while set.join_next().await.is_some() {}
        };
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain_all).await;

        // Notify `serve_client` loops so each client's `cleanup_client` is the sole
        // caller of `client_mux.close().await`, guaranteeing outbound BMUX frames are
        // flushed into the client stream/pipe before `serve_client` returns!
        self.mark_upstream_closed();
    }

    fn enqueue_to_client_slot(
        slot: &mut ClientSlot,
        env: ControlEnvelope,
    ) -> Option<Arc<StreamMux>> {
        let tx = slot.control_tx.as_ref()?;
        match tx.try_send(env) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Drop sender immediately so subsequent envelopes do not spawn
                // duplicate disconnects for the same stalled client.
                slot.control_tx.take();
                Some(Arc::clone(&slot.mux))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                slot.control_tx.take();
                None
            }
        }
    }

    fn disconnect_stalled_clients(stalled: Vec<Arc<StreamMux>>) {
        for mux in stalled {
            tokio::spawn(async move {
                mux.close().await;
            });
        }
    }

    fn route_upstream_control_envelope(&self, env: ControlEnvelope) {
        let up_id = env.id;
        let mut stalled_clients: Vec<Arc<StreamMux>> = Vec::new();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());

            // 1. Route unsolicited guest async events strictly by semantic owner
            //    so guest event IDs (>= 1_000_000) can NEVER collide with or
            //    consume pending client request correlations.
            if is_unsolicited_guest_event(&env.payload) {
                match &env.payload {
                    ControlMessage::SessionProjectionDrained { session_id, .. }
                        if session_id == "__shutdown_ready__" =>
                    {
                        // Deliver strictly to the originating shutdown owner (or, only when
                        // no shutdown owner was disconnected, to the sole attached client).
                        let target_cid = if st.shutting_down {
                            st.shutdown_owner
                        } else if st.clients.len() == 1 && st.reserved_clients == 0 {
                            st.clients.keys().next().copied()
                        } else {
                            None
                        };
                        if let Some(cid) = target_cid
                            && let Some(slot) = st.clients.get_mut(&cid)
                            && let Some(stalled) = Self::enqueue_to_client_slot(slot, env)
                        {
                            stalled_clients.push(stalled);
                        }
                    }
                    ControlMessage::SessionExited { session_id, .. } => {
                        let owner_cid = match st.sessions.get_mut(session_id) {
                            Some(o) => match &mut o.phase {
                                SessionPhase::Cancelling {
                                    cancel_sent: true, ..
                                } => {
                                    st.sessions.remove(session_id);
                                    st.cancelling_reqs.retain(|_, sid| sid != session_id);
                                    st.cancelling_start_reqs.retain(|_, sid| sid != session_id);
                                    None
                                }
                                SessionPhase::Cancelling {
                                    cancel_sent: false,
                                    exited_seen,
                                    ..
                                } => {
                                    *exited_seen = true;
                                    None
                                }
                                _ => {
                                    o.phase = SessionPhase::Exited;
                                    Some(o.owner_client_id)
                                }
                            },
                            None => None,
                        };
                        if let Some(cid) = owner_cid
                            && let Some(slot) = st.clients.get_mut(&cid)
                            && let Some(stalled) = Self::enqueue_to_client_slot(slot, env)
                        {
                            stalled_clients.push(stalled);
                        }
                    }
                    ControlMessage::Error { code, .. } if code == "E_PHANTOM_RECOVERY_FAILED" => {
                        for slot in st.clients.values_mut() {
                            if let Some(stalled) = Self::enqueue_to_client_slot(slot, env.clone()) {
                                stalled_clients.push(stalled);
                            }
                        }
                    }
                    _ => {}
                }
            } else {
                // 2. Correlated replies and session-scoped messages.
                // Handle replies to disconnected clients' in-flight `StartSession` requests so
                // we accurately distinguish confirmed failed starts from established sessions.
                if let Some(start_sid) = st.cancelling_start_reqs.remove(&up_id) {
                    let cancel_pending = st.cancelling_reqs.values().any(|s| s == &start_sid);
                    let mut remove_now = false;
                    if let Some(own) = st.sessions.get_mut(&start_sid)
                        && let SessionPhase::Cancelling {
                            cancel_sent,
                            start_req_id,
                            start_failed,
                            ..
                        } = &mut own.phase
                        && *start_req_id == Some(up_id)
                    {
                        *start_req_id = None;
                        if matches!(env.payload, ControlMessage::Error { .. }) {
                            *start_failed = true;
                            if *cancel_sent && !cancel_pending {
                                remove_now = true;
                            }
                        }
                    }
                    if remove_now {
                        st.sessions.remove(&start_sid);
                    }
                    st.prune_completed_fire_and_forget_before(up_id);
                    return;
                }
                // Handle replies to hub-initiated `CancelSession` requests: ONLY release the
                // reservation on `Error` if the session was confirmed to have failed `StartSession`
                // (never release an established session whose delayed `SessionExited` may still be
                // queued in `berth-guestd::spawn_exit_forwarder`!).
                if let ControlMessage::Error { .. } = env.payload
                    && let Some(cancel_sid) = st.cancelling_reqs.remove(&up_id)
                {
                    if let Some(own) = st.sessions.get(&cancel_sid)
                        && matches!(
                            own.phase,
                            SessionPhase::Cancelling {
                                start_failed: true,
                                ..
                            }
                        )
                    {
                        st.sessions.remove(&cancel_sid);
                    }
                    st.prune_completed_fire_and_forget_before(up_id);
                    return;
                }
                if let ControlMessage::Error { ref code, .. } = env.payload
                    && code == "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA"
                {
                    st.shutting_down = false;
                }

                // Multi-chunk `SessionSyncChunk` ONLY correlates against a
                // `SessionSyncRequest` entry (never an unrelated `Hello` /
                // `StartSession` whose upstream ID overlapped guestd's
                // `replicate_final_deltas()` event counter >= 1_000_000).
                let is_sync_chunk = matches!(env.payload, ControlMessage::SessionSyncChunk { .. });
                let pending = if is_sync_chunk {
                    st.pending_requests
                        .get(&up_id)
                        .filter(|p| p.is_sync_request)
                        .map(|p| (p.client_id, p.client_req_id, p.start_session_id.clone()))
                } else {
                    st.remove_pending(up_id)
                        .map(|p| (p.client_id, p.client_req_id, p.start_session_id))
                };

                if pending.is_some() {
                    st.prune_completed_fire_and_forget_before(up_id);
                }

                // Update session lifecycle phase strictly for the matching StartSession req_id.
                if let Some((cid, _, Some(ref started_sid))) = pending {
                    match &env.payload {
                        ControlMessage::SessionStarted { .. } => {
                            if let Some(own) = st.sessions.get_mut(started_sid)
                                && own.owner_client_id == cid
                                && matches!(own.phase, SessionPhase::Starting { req_id, .. } if req_id == up_id)
                            {
                                own.phase = SessionPhase::Live;
                            }
                        }
                        ControlMessage::Error { .. } => {
                            let rollback = st.sessions.get(started_sid).and_then(|own| {
                                if own.owner_client_id == cid
                                    && let SessionPhase::Starting {
                                        req_id,
                                        prev_exited,
                                    } = own.phase
                                    && req_id == up_id
                                {
                                    Some(prev_exited)
                                } else {
                                    None
                                }
                            });
                            if let Some(prev_exited) = rollback {
                                if prev_exited {
                                    if let Some(own) = st.sessions.get_mut(started_sid) {
                                        own.phase = SessionPhase::Exited;
                                    }
                                } else {
                                    st.sessions.remove(started_sid);
                                    if let Some(slot) = st.clients.get_mut(&cid) {
                                        slot.owned_sessions.remove(started_sid);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }

                let target_by_session = env
                    .payload
                    .session_id()
                    .and_then(|sid| st.sessions.get(sid).map(|o| o.owner_client_id));

                if let Some((cid, client_req_id, _)) = pending {
                    let restored = ControlEnvelope::new(client_req_id, env.payload);
                    if let Some(slot) = st.clients.get_mut(&cid)
                        && let Some(stalled) = Self::enqueue_to_client_slot(slot, restored)
                    {
                        stalled_clients.push(stalled);
                    }
                } else if let Some(cid) = target_by_session {
                    if let Some(slot) = st.clients.get_mut(&cid)
                        && let Some(stalled) = Self::enqueue_to_client_slot(slot, env)
                    {
                        stalled_clients.push(stalled);
                    }
                } else if is_sync_chunk
                    && st.shutting_down
                    && let Some(cid) = st.shutdown_owner
                    && let Some(slot) = st.clients.get_mut(&cid)
                {
                    if let Some(stalled) = Self::enqueue_to_client_slot(slot, env) {
                        stalled_clients.push(stalled);
                    }
                } else if let ControlMessage::Error { ref code, .. } = env.payload
                    && code == "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA"
                    && let Some(cid) = st.shutdown_owner.take()
                    && let Some(slot) = st.clients.get_mut(&cid)
                    && let Some(stalled) = Self::enqueue_to_client_slot(slot, env)
                {
                    stalled_clients.push(stalled);
                }
            }
        }

        Self::disconnect_stalled_clients(stalled_clients);
    }

    async fn run_upstream_reverse_acceptor(self: &Arc<Self>) {
        // NOTE: Do NOT call `self.mark_upstream_closed()` when `accept_stream()`
        // returns `None`! BMUX closes the accept queue as soon as upstream begins
        // shutdown while already-buffered control frames (e.g. `__shutdown_ready__`)
        // are still being drained by `run_upstream_control_reader`.
        while let Some(up_stream) = self.upstream.accept_stream().await {
            let hub = Arc::clone(self);
            let handle = tokio::spawn(async move {
                hub.handle_upstream_reverse_stream(up_stream).await;
            });
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.reverse_tasks.retain(|h| !h.is_finished());
            if st.closed {
                handle.abort();
                break;
            }
            st.reverse_tasks.push(handle);
        }
    }

    async fn handle_upstream_reverse_stream(self: &Arc<Self>, up_stream: MuxStream) {
        let kind = up_stream.channel();
        let up_stream_id = up_stream.id();

        // Guest-initiated reverse streams (currently `ChannelKind::Gateway`) MUST
        // identify the target `session_id` in frame 0 so we route strictly to the
        // owning client.
        let first_frame = match tokio::time::timeout(STREAM_BIND_TIMEOUT, up_stream.recv()).await {
            Ok(Ok(Some(bytes))) => bytes,
            _ => {
                let _ = up_stream.cancel().await;
                return;
            }
        };
        let Some(session_id) = parse_stream_bind_session_id(&first_frame) else {
            let _ = up_stream.cancel().await;
            return;
        };

        let target_client = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.sessions
                .get(&session_id)
                .map(|o| o.owner_client_id)
                .and_then(|cid| {
                    st.clients.get_mut(&cid).map(|slot| {
                        slot.upstream_stream_ids.insert(up_stream_id);
                        (cid, Arc::clone(&slot.mux))
                    })
                })
        };

        let Some((client_id, client_mux)) = target_client else {
            let _ = up_stream.cancel().await;
            return;
        };

        let client_stream = match client_mux.open_stream(kind).await {
            Ok(s) => s,
            Err(_) => {
                let _ = up_stream.cancel().await;
                self.remove_tracked_upstream_stream(client_id, up_stream_id);
                return;
            }
        };

        // Forward frame 0 verbatim as an atomic bind message before splicing.
        if client_stream.send_message(first_frame).await.is_err() {
            let _ = client_stream.cancel().await;
            let _ = up_stream.cancel().await;
            self.remove_tracked_upstream_stream(client_id, up_stream_id);
            return;
        }

        splice_mux_streams(client_stream, up_stream, is_message_framed_channel(kind)).await;
        self.remove_tracked_upstream_stream(client_id, up_stream_id);
    }

    async fn handle_client_stream(self: &Arc<Self>, client_id: u64, stream: MuxStream) {
        let kind = stream.channel();
        if kind == ChannelKind::Control {
            self.handle_client_control_stream(client_id, stream).await;
            return;
        }

        if is_envelope_aux_channel(kind) {
            self.handle_client_envelope_aux_stream(client_id, stream)
                .await;
            return;
        }

        // For session-bound channels (`Pty`, `Exec`, `NetFrame`), inspect frame 0
        // and require an established session reservation belonging to this client.
        let initial_frame: Option<Bytes> = if requires_session_bind_header(kind) {
            let frame = match tokio::time::timeout(STREAM_BIND_TIMEOUT, stream.recv()).await {
                Ok(Ok(Some(bytes))) => bytes,
                _ => {
                    let _ = stream.cancel().await;
                    return;
                }
            };
            let Some(sid) = parse_stream_bind_session_id(&frame) else {
                let _ = stream.cancel().await;
                return;
            };
            let allowed = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.is_session_owned_by(&sid, client_id)
            };
            if !allowed {
                let _ = stream.cancel().await;
                return;
            }
            Some(frame)
        } else {
            None
        };

        let up_stream = match self.upstream.open_stream(kind).await {
            Ok(s) => s,
            Err(_) => {
                let _ = stream.cancel().await;
                return;
            }
        };
        let up_stream_id = up_stream.id();

        let registered = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = st.clients.get_mut(&client_id) {
                slot.upstream_stream_ids.insert(up_stream_id);
                true
            } else {
                false
            }
        };
        if !registered {
            let _ = up_stream.cancel().await;
            let _ = stream.cancel().await;
            return;
        }

        if let Some(first) = initial_frame
            && up_stream.send_message(first).await.is_err()
        {
            let _ = up_stream.cancel().await;
            let _ = stream.cancel().await;
            self.remove_tracked_upstream_stream(client_id, up_stream_id);
            return;
        }

        splice_mux_streams(stream, up_stream, is_message_framed_channel(kind)).await;
        self.remove_tracked_upstream_stream(client_id, up_stream_id);
    }

    /// Relays control-envelope auxiliary channels (`StatusPush`, `InboxPush`,
    /// `SessionSync`) while enforcing session ownership on every session-scoped
    /// envelope and allowing legitimate VM-level recovery (`SessionSyncRequest` /
    /// `SessionSyncAck`) strictly on `ChannelKind::SessionSync`.
    async fn handle_client_envelope_aux_stream(
        self: &Arc<Self>,
        client_id: u64,
        stream: MuxStream,
    ) {
        let kind = stream.channel();
        let (client_rd, client_wr) = stream.split();
        let client_wr = Arc::new(client_wr);

        struct AbortOnDrop(Option<JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }

        let mut up_wr: Option<MuxStreamWriter> = None;
        let mut up_stream_id: Option<u32> = None;
        let mut up_to_client_task = AbortOnDrop(None);

        while let Ok(Some(env)) = client_rd.recv_control().await {
            let validation: Result<(), (&'static str, String)> = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    break;
                }
                match kind {
                    ChannelKind::StatusPush => match &env.payload {
                        ControlMessage::StatusSnapshot { session_id, .. } => {
                            if st.is_session_owned_by(session_id, client_id) {
                                Ok(())
                            } else {
                                Err((
                                    "E_SESSION_OWNERSHIP",
                                    format!(
                                        "session '{session_id}' is not owned by this client on StatusPush"
                                    ),
                                ))
                            }
                        }
                        _ => Err((
                            "E_UNEXPECTED_MESSAGE",
                            "StatusPush only accepts StatusSnapshot envelopes".to_string(),
                        )),
                    },
                    ChannelKind::InboxPush => match &env.payload {
                        ControlMessage::InboxDeliver { session_id, .. }
                        | ControlMessage::InboxPurge { session_id } => {
                            if st.is_session_owned_by(session_id, client_id) {
                                Ok(())
                            } else {
                                Err((
                                    "E_SESSION_OWNERSHIP",
                                    format!(
                                        "session '{session_id}' is not owned by this client on InboxPush"
                                    ),
                                ))
                            }
                        }
                        _ => Err((
                            "E_UNEXPECTED_MESSAGE",
                            "InboxPush only accepts InboxDeliver and InboxPurge envelopes"
                                .to_string(),
                        )),
                    },
                    ChannelKind::SessionSync => match &env.payload {
                        ControlMessage::SessionProjectionWatch { session_id, .. } => {
                            if st.is_session_owned_by(session_id, client_id) {
                                Ok(())
                            } else {
                                Err((
                                    "E_SESSION_OWNERSHIP",
                                    format!(
                                        "session '{session_id}' is not owned by this client on SessionSync"
                                    ),
                                ))
                            }
                        }
                        ControlMessage::SessionSyncRequest { .. }
                        | ControlMessage::SessionSyncAck { .. } => Ok(()),
                        _ => Err((
                            "E_UNEXPECTED_MESSAGE",
                            "SessionSync only accepts SessionSyncRequest, SessionSyncAck, and SessionProjectionWatch".to_string(),
                        )),
                    },
                    _ => Err((
                        "E_UNEXPECTED_MESSAGE",
                        format!("unexpected auxiliary channel {kind:?}"),
                    )),
                }
            };

            if let Err((code, message)) = validation {
                let err_env = ControlEnvelope::new(
                    env.id,
                    ControlMessage::Error {
                        code: code.to_string(),
                        message,
                    },
                );
                if client_wr.send_control(&err_env).await.is_err() {
                    break;
                }
                if kind == ChannelKind::SessionSync
                    && matches!(env.payload, ControlMessage::SessionProjectionWatch { .. })
                {
                    // Send FIN and wait boundedly for the client to read the Error
                    // and close/FIN its write half so `StreamHandle::drop` does not
                    // prematurely cancel-and-purge the Error frame in flight.
                    let _ = client_wr.finish().await;
                    let _ = tokio::time::timeout(Duration::from_secs(1), async {
                        while let Ok(Some(_)) = client_rd.recv().await {}
                    })
                    .await;
                    break;
                }
                continue;
            }

            if up_wr.is_none() {
                let up_stream = match self.upstream.open_stream(kind).await {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = client_wr.cancel().await;
                        break;
                    }
                };
                let sid = up_stream.id();
                let registered = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(slot) = st.clients.get_mut(&client_id) {
                        slot.upstream_stream_ids.insert(sid);
                        true
                    } else {
                        false
                    }
                };
                if !registered {
                    let _ = up_stream.cancel().await;
                    let _ = client_wr.cancel().await;
                    break;
                }
                let (u_rd, u_wr) = up_stream.split();
                let c_wr = Arc::clone(&client_wr);
                let task = tokio::spawn(async move {
                    let mut upstream_errored = false;
                    loop {
                        match u_rd.recv_control().await {
                            Ok(Some(reply_env)) => {
                                if c_wr.send_control(&reply_env).await.is_err() {
                                    let _ = u_rd.cancel().await;
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                upstream_errored = true;
                                break;
                            }
                        }
                    }
                    // Promptly propagate upstream FIN or cancellation to the
                    // client even while the client keeps its write half open!
                    if upstream_errored {
                        let _ = c_wr.cancel().await;
                    } else {
                        let _ = c_wr.finish().await;
                    }
                });
                up_wr = Some(u_wr);
                up_stream_id = Some(sid);
                up_to_client_task.0 = Some(task);
            }

            if let Some(ref writer) = up_wr
                && writer.send_control(&env).await.is_err()
            {
                break;
            }
        }

        if let Some(writer) = up_wr {
            let _ = writer.finish().await;
        }
        if let Some(task) = up_to_client_task.0.take() {
            let _ = task.await;
        }
        let _ = client_wr.finish().await;
        if let Some(sid) = up_stream_id {
            self.remove_tracked_upstream_stream(client_id, sid);
        }
    }

    async fn handle_client_control_stream(self: &Arc<Self>, client_id: u64, stream: MuxStream) {
        let (reader, writer) = stream.split();
        let (tx, mut rx) = mpsc::channel::<ControlEnvelope>(CLIENT_CONTROL_QUEUE_CAPACITY);

        let client_mux = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(slot) = st.clients.get_mut(&client_id) else {
                return;
            };
            let mux = Arc::clone(&slot.mux);
            let mux_for_writer = Arc::clone(&mux);
            let writer_task = tokio::spawn(async move {
                while let Some(env) = rx.recv().await {
                    match tokio::time::timeout(
                        CLIENT_CONTROL_WRITE_TIMEOUT,
                        writer.send_control(&env),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        _ => {
                            let _ = writer.cancel().await;
                            mux_for_writer.close().await;
                            return;
                        }
                    }
                }
                let _ = writer.finish().await;
            });
            // Move the sole Sender into `slot.control_tx` (do NOT retain a local clone
            // here) so dropping `slot.control_tx` during EOF drain immediately closes
            // `rx` instead of blocking `writer_task` until `SHUTDOWN_DRAIN_TIMEOUT`.
            slot.control_tx = Some(tx);
            if let Some(old_wt) = slot.control_writer_task.replace(writer_task) {
                old_wt.abort();
            }
            mux
        };

        while let Ok(Some(env)) = reader.recv_control().await {
            let client_req_id = env.id;
            let payload = env.payload;

            enum ControlAction {
                Forward {
                    up_id: u64,
                    encoded: Bytes,
                    rollback_start: Option<(String, bool)>,
                    is_shutdown: bool,
                },
                LocalReply(Box<ControlEnvelope>),
            }
            let local_err = |code: &str, message: String| -> ControlAction {
                ControlAction::LocalReply(Box::new(ControlEnvelope::new(
                    client_req_id,
                    ControlMessage::Error {
                        code: code.to_string(),
                        message,
                    },
                )))
            };

            // Fast local duplicate-session rejection BEFORE awaiting `upstream_control`
            // so a sibling trying to reuse an active or cancelling session ID gets an
            // immediate `E_DUPLICATE_SESSION` even while upstream credit is exhausted
            // (authoritative validation still runs under `upstream_control` below).
            if let ControlMessage::StartSession { ref session_id, .. } = payload {
                let fast_dup_msg = {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.closed || !st.clients.contains_key(&client_id) {
                        break;
                    }
                    st.sessions.get(session_id).and_then(|existing| {
                        if existing.owner_client_id == client_id
                            && matches!(existing.phase, SessionPhase::Exited)
                        {
                            None
                        } else if matches!(existing.phase, SessionPhase::Cancelling { .. }) {
                            Some(format!(
                                "session '{session_id}' is currently cancelling after owner disconnect"
                            ))
                        } else {
                            Some(format!(
                                "session '{session_id}' is already active on this Micro-VM"
                            ))
                        }
                    })
                };
                if let Some(msg) = fast_dup_msg {
                    let reply = ControlEnvelope::new(
                        client_req_id,
                        ControlMessage::Error {
                            code: "E_DUPLICATE_SESSION".to_string(),
                            message: msg,
                        },
                    );
                    let stalled = {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.clients
                            .get_mut(&client_id)
                            .and_then(|slot| Self::enqueue_to_client_slot(slot, reply))
                    };
                    if let Some(stalled_mux) = stalled {
                        Self::disconnect_stalled_clients(vec![stalled_mux]);
                        break;
                    }
                    continue;
                }
            }

            // Hold `upstream_control` across upstream ID allocation + encoding validation +
            // pending insertion + `writer.send_message` so:
            // 1) upstream wire order strictly matches monotonically increasing `up_id` order;
            // 2) remapped envelopes exceeding `MAX_CONTROL_JSON_BYTES` fail locally per-request
            //    with ZERO hub state mutation and ZERO disruption to sibling clients!
            let ctrl_guard = self.upstream_control.lock().await;
            let peek_up_id = self.next_upstream_req_id.load(Ordering::Relaxed);

            let action = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed || !st.clients.contains_key(&client_id) {
                    break;
                }
                match &payload {
                    ControlMessage::Shutdown { .. } => {
                        let active = st.clients.len() + st.reserved_clients;
                        if active > 1 {
                            local_err(
                                "E_VM_BUSY",
                                format!(
                                    "cannot shut down shared Micro-VM: {active} active client(s) connected"
                                ),
                            )
                        } else if st.shutting_down {
                            local_err(
                                "E_SHUTDOWN_IN_PROGRESS",
                                "Micro-VM shutdown is already in progress".to_string(),
                            )
                        } else {
                            match ControlEnvelope::new(peek_up_id, payload).encode_json_bytes() {
                                Err(err) => local_err("E_CONTROL_FRAME_TOO_LARGE", err.to_string()),
                                Ok(encoded) => {
                                    let up_id =
                                        self.next_upstream_req_id.fetch_add(1, Ordering::Relaxed);
                                    match st.try_record_pending(
                                        up_id,
                                        client_id,
                                        client_req_id,
                                        true,
                                        false,
                                        None,
                                    ) {
                                        Ok(()) => {
                                            st.shutting_down = true;
                                            st.shutdown_owner = Some(client_id);
                                            ControlAction::Forward {
                                                up_id,
                                                encoded,
                                                rollback_start: None,
                                                is_shutdown: true,
                                            }
                                        }
                                        Err(()) => local_err(
                                            "E_TOO_MANY_PENDING_REQUESTS",
                                            format!(
                                                "too many in-flight control requests (max {MAX_PENDING_REQUESTS})"
                                            ),
                                        ),
                                    }
                                }
                            }
                        }
                    }
                    ControlMessage::StartSession { session_id, .. } => {
                        let existing = st.sessions.get(session_id).copied();
                        let duplicate_conflict = match existing {
                            Some(own) if matches!(own.phase, SessionPhase::Cancelling { .. }) => {
                                Some(format!(
                                    "session '{session_id}' is currently cancelling after owner disconnect"
                                ))
                            }
                            Some(own) if own.owner_client_id != client_id => Some(format!(
                                "session '{session_id}' is already owned by another client"
                            )),
                            Some(own)
                                if matches!(
                                    own.phase,
                                    SessionPhase::Starting { .. } | SessionPhase::Live
                                ) =>
                            {
                                Some(format!("session '{session_id}' is already active"))
                            }
                            _ => None,
                        };
                        if let Some(msg) = duplicate_conflict {
                            local_err("E_DUPLICATE_SESSION", msg)
                        } else {
                            let prev_exited =
                                existing.is_some_and(|own| own.phase == SessionPhase::Exited);
                            let sid = session_id.clone();
                            match ControlEnvelope::new(peek_up_id, payload).encode_json_bytes() {
                                Err(err) => local_err("E_CONTROL_FRAME_TOO_LARGE", err.to_string()),
                                Ok(encoded) => {
                                    let up_id =
                                        self.next_upstream_req_id.fetch_add(1, Ordering::Relaxed);
                                    match st.try_record_pending(
                                        up_id,
                                        client_id,
                                        client_req_id,
                                        true,
                                        false,
                                        Some(sid.clone()),
                                    ) {
                                        Ok(()) => {
                                            st.sessions.insert(
                                                sid.clone(),
                                                SessionOwnership {
                                                    owner_client_id: client_id,
                                                    phase: SessionPhase::Starting {
                                                        req_id: up_id,
                                                        prev_exited,
                                                    },
                                                },
                                            );
                                            if let Some(slot) = st.clients.get_mut(&client_id) {
                                                slot.owned_sessions.insert(sid.clone());
                                            }
                                            ControlAction::Forward {
                                                up_id,
                                                encoded,
                                                rollback_start: Some((sid, prev_exited)),
                                                is_shutdown: false,
                                            }
                                        }
                                        Err(()) => local_err(
                                            "E_TOO_MANY_PENDING_REQUESTS",
                                            format!(
                                                "too many in-flight control requests (max {MAX_PENDING_REQUESTS})"
                                            ),
                                        ),
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        let ownership_err = if let Some(sid) = payload.session_id() {
                            match st.sessions.get(sid) {
                                Some(own)
                                    if own.owner_client_id == client_id
                                        && !matches!(
                                            own.phase,
                                            SessionPhase::Cancelling { .. }
                                        ) =>
                                {
                                    None
                                }
                                Some(_) => Some((
                                    "E_SESSION_OWNERSHIP",
                                    format!(
                                        "session '{sid}' belongs to another client on this Micro-VM"
                                    ),
                                )),
                                None => {
                                    Some(("E_UNKNOWN_SESSION", format!("unknown session: {sid}")))
                                }
                            }
                        } else {
                            None
                        };

                        if let Some((code, message)) = ownership_err {
                            local_err(code, message)
                        } else {
                            let expects_reply = control_request_expects_reply(&payload);
                            let is_sync_request =
                                matches!(payload, ControlMessage::SessionSyncRequest { .. });
                            match ControlEnvelope::new(peek_up_id, payload).encode_json_bytes() {
                                Err(err) => local_err("E_CONTROL_FRAME_TOO_LARGE", err.to_string()),
                                Ok(encoded) => {
                                    let up_id =
                                        self.next_upstream_req_id.fetch_add(1, Ordering::Relaxed);
                                    match st.try_record_pending(
                                        up_id,
                                        client_id,
                                        client_req_id,
                                        expects_reply,
                                        is_sync_request,
                                        None,
                                    ) {
                                        Ok(()) => ControlAction::Forward {
                                            up_id,
                                            encoded,
                                            rollback_start: None,
                                            is_shutdown: false,
                                        },
                                        Err(()) => local_err(
                                            "E_TOO_MANY_PENDING_REQUESTS",
                                            format!(
                                                "too many in-flight control requests (max {MAX_PENDING_REQUESTS})"
                                            ),
                                        ),
                                    }
                                }
                            }
                        }
                    }
                }
            };

            match action {
                ControlAction::LocalReply(reply) => {
                    drop(ctrl_guard);
                    let send_ok = {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(slot) = st.clients.get_mut(&client_id) {
                            if slot.control_tx.is_some() {
                                Self::enqueue_to_client_slot(slot, *reply).is_none()
                                    && slot.control_tx.is_some()
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if !send_ok {
                        client_mux.close().await;
                        break;
                    }
                }
                ControlAction::Forward {
                    up_id,
                    encoded,
                    rollback_start,
                    is_shutdown,
                } => {
                    // Cancellation-safe guards: if this task is aborted while awaiting
                    // BMUX flow-control credit BEFORE the frame is actually enqueued
                    // upstream:
                    // - `PendingShutdownGuard` rolls back `st.shutting_down` so admissions
                    //   do not stay wedged when `Shutdown` never reached `berth-guestd`.
                    // - `PendingStartGuard` rolls back provisional `Starting` (or marks a
                    //   `Cancelling` entry `start_failed = true`) so an unenqueued
                    //   `StartSession` can never permanently reserve the session ID.
                    struct PendingShutdownGuard<'a> {
                        hub: &'a VmMuxHub,
                        disarmed: bool,
                    }
                    impl Drop for PendingShutdownGuard<'_> {
                        fn drop(&mut self) {
                            if !self.disarmed {
                                let mut st =
                                    self.hub.state.lock().unwrap_or_else(|e| e.into_inner());
                                if !st.closed {
                                    st.shutting_down = false;
                                    st.shutdown_owner = None;
                                }
                            }
                        }
                    }
                    struct PendingStartGuard<'a> {
                        hub: &'a VmMuxHub,
                        client_id: u64,
                        up_id: u64,
                        sid: String,
                        prev_exited: bool,
                        disarmed: bool,
                    }
                    impl Drop for PendingStartGuard<'_> {
                        fn drop(&mut self) {
                            if !self.disarmed {
                                let mut st =
                                    self.hub.state.lock().unwrap_or_else(|e| e.into_inner());
                                let _ = st.remove_pending(self.up_id);
                                st.cancelling_start_reqs.remove(&self.up_id);
                                let cancel_pending =
                                    st.cancelling_reqs.values().any(|s| s == &self.sid);
                                let mut remove_sid = false;
                                if let Some(own) = st.sessions.get_mut(&self.sid)
                                    && own.owner_client_id == self.client_id
                                {
                                    match &mut own.phase {
                                        SessionPhase::Starting { req_id, .. }
                                            if *req_id == self.up_id =>
                                        {
                                            if self.prev_exited {
                                                own.phase = SessionPhase::Exited;
                                            } else {
                                                remove_sid = true;
                                            }
                                        }
                                        SessionPhase::Cancelling {
                                            cancel_sent,
                                            start_req_id,
                                            start_failed,
                                            ..
                                        } if *start_req_id == Some(self.up_id) => {
                                            *start_req_id = None;
                                            *start_failed = true;
                                            if *cancel_sent && !cancel_pending {
                                                remove_sid = true;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                if remove_sid {
                                    st.sessions.remove(&self.sid);
                                    if let Some(slot) = st.clients.get_mut(&self.client_id) {
                                        slot.owned_sessions.remove(&self.sid);
                                    }
                                }
                            }
                        }
                    }
                    let mut shutdown_guard = is_shutdown.then(|| PendingShutdownGuard {
                        hub: self,
                        disarmed: false,
                    });
                    let mut start_guard =
                        rollback_start
                            .as_ref()
                            .map(|(sid, prev_exited)| PendingStartGuard {
                                hub: self,
                                client_id,
                                up_id,
                                sid: sid.clone(),
                                prev_exited: *prev_exited,
                                disarmed: false,
                            });

                    let send_res = match ctrl_guard.as_ref() {
                        Some(w) => w.send_message(encoded).await,
                        None => Err(ProtocolError::MuxClosed),
                    };
                    if send_res.is_ok() {
                        if let Some(ref mut g) = shutdown_guard {
                            g.disarmed = true;
                        }
                        if let Some(ref mut g) = start_guard {
                            g.disarmed = true;
                        }
                    }
                    drop(start_guard);
                    drop(shutdown_guard);
                    drop(ctrl_guard);
                    if send_res.is_err() {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = st.remove_pending(up_id);
                        // Round 14 P2-1: Do NOT call `mark_upstream_closed()` while
                        // `run_upstream_control_reader` is active so already-buffered
                        // terminal frames (e.g. `__shutdown_ready__`) finish routing
                        // before clients are notified to detach!
                        if !st.control_reader_started {
                            st.closed = true;
                            drop(st);
                            self.mark_upstream_closed();
                        }
                        break;
                    }
                }
            }
        }
    }

    fn remove_tracked_upstream_stream(&self, client_id: u64, up_stream_id: u32) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = st.clients.get_mut(&client_id) {
            slot.upstream_stream_ids.remove(&up_stream_id);
        }
    }

    async fn cleanup_client(self: &Arc<Self>, client_id: u64, client_mux: &Arc<StreamMux>) {
        let (removed, sessions_to_cancel) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut slot = st.clients.remove(&client_id);
            let mut to_cancel = Vec::new();
            if let Some(ref mut s) = slot {
                s.control_tx.take();
                for sid in &s.owned_sessions {
                    if let Some(own) = st.sessions.get(sid).copied()
                        && own.owner_client_id == client_id
                    {
                        match own.phase {
                            SessionPhase::Starting { req_id, .. } => {
                                if let Some(entry) = st.sessions.get_mut(sid) {
                                    entry.phase = SessionPhase::Cancelling {
                                        cancel_sent: false,
                                        exited_seen: false,
                                        start_req_id: Some(req_id),
                                        start_failed: false,
                                    };
                                }
                                st.cancelling_start_reqs.insert(req_id, sid.clone());
                                to_cancel.push(sid.clone());
                            }
                            SessionPhase::Live => {
                                if let Some(entry) = st.sessions.get_mut(sid) {
                                    entry.phase = SessionPhase::Cancelling {
                                        cancel_sent: false,
                                        exited_seen: false,
                                        start_req_id: None,
                                        start_failed: false,
                                    };
                                }
                                to_cancel.push(sid.clone());
                            }
                            _ => {
                                st.sessions.remove(sid);
                            }
                        }
                    }
                }
            }
            st.remove_pending_for_client(client_id);
            if st.shutdown_owner == Some(client_id) {
                // Keep `st.shutting_down = true` while an already-forwarded Shutdown
                // may still be draining guest sessions; only explicit refusal or
                // upstream closure may clear shutdown state.
                st.shutdown_owner = None;
            }
            self.active_clients
                .store(st.clients.len() + st.reserved_clients, Ordering::Release);
            (slot, to_cancel)
        };

        if let Some(slot) = removed {
            if let Some(wt) = slot.control_writer_task {
                let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, wt).await;
            }
            // Drain all queued outbound BMUX frames (including terminal
            // `__shutdown_ready__` + FIN) BEFORE aborting `slot.tasks` so
            // dropping `MuxStreamReader` never triggers `StreamHandle::drop`'s
            // cancel-and-purge on an active control stream!
            client_mux.close().await;
            for task in slot.tasks {
                task.abort();
                let _ = task.await;
            }
            if !self.is_upstream_closed() {
                for up_id in slot.upstream_stream_ids {
                    let _ = self.upstream.cancel_stream(up_id).await;
                }
                if !sessions_to_cancel.is_empty() {
                    // Round 17 P1-1: Spawn crash-cancellation dispatch onto the hub's
                    // tracked `upstream_tasks` so `serve_client()` and daemon worker
                    // threads return promptly even when upstream flow-control credit is
                    // exhausted (preventing daemon-shutdown hangs), while keeping
                    // unlimited retries during normal operation and clean abort/wakeup
                    // inside `VmMuxHub::close()`!
                    let hub_cancel = Arc::clone(self);
                    let cancel_sids = sessions_to_cancel.clone();
                    let cancel_task = tokio::spawn(async move {
                        hub_cancel
                            .dispatch_crash_cancellations(client_id, cancel_sids)
                            .await;
                    });
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.upstream_tasks.retain(|h| !h.is_finished());
                    if st.closed {
                        cancel_task.abort();
                        for sid in &sessions_to_cancel {
                            if let Some(own) = st.sessions.get(sid)
                                && own.owner_client_id == client_id
                                && matches!(own.phase, SessionPhase::Cancelling { .. })
                            {
                                st.sessions.remove(sid);
                                st.cancelling_reqs.retain(|_, s| s != sid);
                                st.cancelling_start_reqs.retain(|_, s| s != sid);
                            }
                        }
                    } else {
                        st.upstream_tasks.push(cancel_task);
                    }
                    return;
                }
            }
        } else {
            client_mux.close().await;
        }

        // If upstream is closed, release any leftover `Cancelling` reservations.
        if self.is_upstream_closed() && !sessions_to_cancel.is_empty() {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for sid in sessions_to_cancel {
                if let Some(own) = st.sessions.get(&sid)
                    && own.owner_client_id == client_id
                    && matches!(own.phase, SessionPhase::Cancelling { .. })
                {
                    st.sessions.remove(&sid);
                    st.cancelling_reqs.retain(|_, s| s != &sid);
                    st.cancelling_start_reqs.retain(|_, s| s != &sid);
                }
            }
        }
    }

    async fn dispatch_crash_cancellations(
        self: &Arc<Self>,
        client_id: u64,
        sessions_to_cancel: Vec<String>,
    ) {
        for sid in &sessions_to_cancel {
            if self.is_upstream_closed() {
                break;
            }
            let ctrl_guard = self.upstream_control.lock().await;
            let cancel_plan = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    st.sessions.remove(sid);
                    None
                } else {
                    match st.sessions.get_mut(sid) {
                        Some(own)
                            if own.owner_client_id == client_id
                                && matches!(
                                    own.phase,
                                    SessionPhase::Cancelling {
                                        cancel_sent: false,
                                        exited_seen: true,
                                        ..
                                    } | SessionPhase::Cancelling {
                                        cancel_sent: false,
                                        start_failed: true,
                                        ..
                                    }
                                ) =>
                        {
                            st.sessions.remove(sid);
                            st.cancelling_start_reqs.retain(|_, s| s != sid);
                            None
                        }
                        Some(own)
                            if own.owner_client_id == client_id
                                && matches!(
                                    own.phase,
                                    SessionPhase::Cancelling {
                                        cancel_sent: false,
                                        ..
                                    }
                                ) =>
                        {
                            let cancel_id =
                                self.next_upstream_req_id.fetch_add(1, Ordering::Relaxed);
                            if let SessionPhase::Cancelling { cancel_sent, .. } = &mut own.phase {
                                *cancel_sent = true;
                            }
                            st.cancelling_reqs.insert(cancel_id, sid.clone());
                            Some(cancel_id)
                        }
                        _ => None,
                    }
                }
            };
            if let Some(cancel_id) = cancel_plan {
                let env = ControlEnvelope::new(
                    cancel_id,
                    ControlMessage::CancelSession {
                        session_id: sid.clone(),
                    },
                );
                let send_ok = match ctrl_guard.as_ref() {
                    Some(w) if !self.is_upstream_closed() => w.send_control(&env).await.is_ok(),
                    _ => false,
                };
                drop(ctrl_guard);
                if !send_ok {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.cancelling_reqs.remove(&cancel_id);
                    if let Some(own) = st.sessions.get(sid)
                        && own.owner_client_id == client_id
                        && matches!(own.phase, SessionPhase::Cancelling { .. })
                    {
                        st.sessions.remove(sid);
                    }
                    if !st.control_reader_started {
                        st.closed = true;
                        drop(st);
                        self.mark_upstream_closed();
                    }
                    break;
                }
            } else {
                drop(ctrl_guard);
            }
        }

        if self.is_upstream_closed() {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for sid in sessions_to_cancel {
                if let Some(own) = st.sessions.get(&sid)
                    && own.owner_client_id == client_id
                    && matches!(own.phase, SessionPhase::Cancelling { .. })
                {
                    st.sessions.remove(&sid);
                    st.cancelling_reqs.retain(|_, s| s != &sid);
                    st.cancelling_start_reqs.retain(|_, s| s != &sid);
                }
            }
        }
    }
}

async fn splice_mux_streams(a: MuxStream, b: MuxStream, message_framed: bool) {
    let (a_rd, a_wr) = a.split();
    let (b_rd, b_wr) = b.split();

    let a_to_b = copy_one_way(a_rd, b_wr, message_framed);
    let b_to_a = copy_one_way(b_rd, a_wr, message_framed);
    let _ = tokio::join!(a_to_b, b_to_a);
}

async fn copy_one_way(rd: MuxStreamReader, wr: MuxStreamWriter, message_framed: bool) {
    loop {
        match rd.recv().await {
            Ok(Some(chunk)) => {
                let res = if message_framed {
                    wr.send_message(chunk).await
                } else {
                    wr.send(chunk).await
                };
                if res.is_err() {
                    let _ = rd.cancel().await;
                    let _ = wr.cancel().await;
                    return;
                }
            }
            Ok(None) => {
                let _ = wr.finish().await;
                return;
            }
            Err(_) => {
                let _ = wr.cancel().await;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_start_session(sid: &str) -> ControlMessage {
        ControlMessage::StartSession {
            session_id: sid.to_string(),
            agent: "claude".to_string(),
            argv: vec!["claude".to_string()],
            env: BTreeMap::new(),
            guest_cwd: "/workspace".to_string(),
            term: "xterm-256color".to_string(),
            cols: 120,
            rows: 40,
            workstation_enabled: true,
            read_only_workspace: false,
            prompt_file_path: None,
            prompt_content: None,
            gateway_loopback_port: 18080,
            session_token: "tok".to_string(),
            timezone: None,
            locale: None,
            strict_region: false,
            workstation_host_os: None,
            workstation_host_arch: None,
            workstation_shell: None,
            workstation_mode: None,
            ephemeral_session_mount_relpath: None,
        }
    }

    #[tokio::test]
    async fn two_clients_share_upstream_with_isolated_control_pty_and_gateway_routing() {
        let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));

        // Fake guest server handling Control, Pty echo, and reverse Gateway stream per session.
        let gm = Arc::clone(&guest_mux);
        let guest_task = tokio::spawn(async move {
            let mut ctrl_stream = None;
            while let Some(stream) = gm.accept_stream().await {
                match stream.channel() {
                    ChannelKind::Control => {
                        let (rd, wr) = stream.split();
                        let wr = Arc::new(wr);
                        let gm_for_ctrl = Arc::clone(&gm);
                        ctrl_stream = Some(tokio::spawn(async move {
                            while let Ok(Some(env)) = rd.recv_control().await {
                                match env.payload {
                                    ControlMessage::Hello { .. } => {
                                        let ack = ControlEnvelope::new(
                                            env.id,
                                            ControlMessage::HelloAck {
                                                vm_epoch: 1,
                                                guest_version: "test".into(),
                                                capabilities: vec!["session-projection-v1".into()],
                                            },
                                        );
                                        let _ = wr.send_control(&ack).await;
                                    }
                                    ControlMessage::StartSession { session_id, .. } => {
                                        let ack = ControlEnvelope::new(
                                            env.id,
                                            ControlMessage::SessionStarted {
                                                session_id: session_id.clone(),
                                                pid: 42,
                                            },
                                        );
                                        let _ = wr.send_control(&ack).await;

                                        // Open a reverse Gateway stream addressed to this exact session.
                                        let gm2 = Arc::clone(&gm_for_ctrl);
                                        tokio::spawn(async move {
                                            if let Ok(gw) =
                                                gm2.open_stream(ChannelKind::Gateway).await
                                            {
                                                let bind =
                                                    format!("{{\"session_id\":\"{session_id}\"}}");
                                                let _ = gw.send_message(Bytes::from(bind)).await;
                                                let _ = gw
                                                    .send(Bytes::from(format!("gw:{session_id}")))
                                                    .await;
                                                let _ = gw.finish().await;
                                                let _ = gw.recv().await;
                                            }
                                        });
                                    }
                                    ControlMessage::CancelSession { session_id } => {
                                        let exited = ControlEnvelope::new(
                                            9_000_000,
                                            ControlMessage::SessionExited {
                                                session_id,
                                                exit_code: 143,
                                                signal: Some(15),
                                                stderr: None,
                                            },
                                        );
                                        let _ = wr.send_control(&exited).await;
                                    }
                                    _ => {}
                                }
                            }
                        }));
                    }
                    ChannelKind::Pty => {
                        tokio::spawn(async move {
                            if let Ok(Some(bind)) = stream.recv().await {
                                let _ = stream.send_message(bind).await;
                                while let Ok(Some(data)) = stream.recv().await {
                                    if stream.send(data).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = stream.finish().await;
                            }
                        });
                    }
                    _ => {}
                }
            }
            if let Some(h) = ctrl_stream {
                h.abort();
            }
        });

        // Connect Client A and Client B concurrently to the same VmMuxHub.
        let (cli_a_io, hub_a_io) = tokio::io::duplex(128 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(128 * 1024);
        let hub_a = Arc::clone(&hub);
        let hub_b = Arc::clone(&hub);
        let serve_a = tokio::spawn(async move { hub_a.serve_client(hub_a_io).await });
        let serve_b = tokio::spawn(async move { hub_b.serve_client(hub_b_io).await });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        // Both clients use the SAME client_req_id=1 for Hello and get independent HelloAck(id=1).
        ctrl_a
            .send_control(&ControlEnvelope::new(
                1,
                ControlMessage::Hello {
                    protocol_version: 1,
                    vm_epoch: 0,
                    account_key: "acct-26".into(),
                    client_nonce: "a".into(),
                },
            ))
            .await
            .unwrap();
        ctrl_b
            .send_control(&ControlEnvelope::new(
                1,
                ControlMessage::Hello {
                    protocol_version: 1,
                    vm_epoch: 0,
                    account_key: "acct-26".into(),
                    client_nonce: "b".into(),
                },
            ))
            .await
            .unwrap();
        let ack_a = ctrl_a.recv_control().await.unwrap().unwrap();
        let ack_b = ctrl_b.recv_control().await.unwrap().unwrap();
        assert_eq!(ack_a.id, 1);
        assert_eq!(ack_b.id, 1);
        assert!(matches!(ack_a.payload, ControlMessage::HelloAck { .. }));
        assert!(matches!(ack_b.payload, ControlMessage::HelloAck { .. }));
        assert_eq!(hub.active_clients(), 2);

        // Start two concurrent sessions with colliding client_req_id=2.
        ctrl_a
            .send_control(&ControlEnvelope::new(2, sample_start_session("sess-a")))
            .await
            .unwrap();
        ctrl_b
            .send_control(&ControlEnvelope::new(2, sample_start_session("sess-b")))
            .await
            .unwrap();
        let st_a = ctrl_a.recv_control().await.unwrap().unwrap();
        let st_b = ctrl_b.recv_control().await.unwrap().unwrap();
        assert_eq!(st_a.id, 2);
        assert_eq!(st_b.id, 2);
        assert!(matches!(
            st_a.payload,
            ControlMessage::SessionStarted { ref session_id, .. } if session_id == "sess-a"
        ));
        assert!(matches!(
            st_b.payload,
            ControlMessage::SessionStarted { ref session_id, .. } if session_id == "sess-b"
        ));

        // Each client receives ONLY its own reverse Gateway stream!
        let gw_a = mux_a.accept_stream().await.unwrap();
        let gw_b = mux_b.accept_stream().await.unwrap();
        assert_eq!(gw_a.channel(), ChannelKind::Gateway);
        assert_eq!(gw_b.channel(), ChannelKind::Gateway);
        assert_eq!(
            gw_a.recv().await.unwrap().unwrap(),
            Bytes::from(r#"{"session_id":"sess-a"}"#)
        );
        assert_eq!(
            gw_a.recv().await.unwrap().unwrap(),
            Bytes::from("gw:sess-a")
        );
        let _ = gw_a.finish().await;
        assert_eq!(
            gw_b.recv().await.unwrap().unwrap(),
            Bytes::from(r#"{"session_id":"sess-b"}"#)
        );
        assert_eq!(
            gw_b.recv().await.unwrap().unwrap(),
            Bytes::from("gw:sess-b")
        );
        let _ = gw_b.finish().await;

        // Client A attempting to signal Client B's session is rejected fail-closed!
        ctrl_a
            .send_control(&ControlEnvelope::new(
                3,
                ControlMessage::CancelSession {
                    session_id: "sess-b".into(),
                },
            ))
            .await
            .unwrap();
        let err_env = ctrl_a.recv_control().await.unwrap().unwrap();
        assert_eq!(err_env.id, 3);
        assert!(matches!(
            err_env.payload,
            ControlMessage::Error { ref code, .. } if code == "E_SESSION_OWNERSHIP"
        ));

        // Client A attempting Shutdown while Client B is connected is refused with E_VM_BUSY!
        ctrl_a
            .send_control(&ControlEnvelope::new(
                4,
                ControlMessage::Shutdown {
                    grace_ms: 1000,
                    fstrim: false,
                },
            ))
            .await
            .unwrap();
        let busy_env = ctrl_a.recv_control().await.unwrap().unwrap();
        assert_eq!(busy_env.id, 4);
        assert!(matches!(
            busy_env.payload,
            ControlMessage::Error { ref code, .. } if code == "E_VM_BUSY"
        ));

        // Abruptly disconnect Client A; Client B's PTY & Control must remain 100% alive!
        mux_a.close().await;
        let _ = serve_a.await;
        assert_eq!(hub.active_clients(), 1);
        assert!(!hub.is_upstream_closed());

        let pty_b = mux_b.open_stream(ChannelKind::Pty).await.unwrap();
        pty_b
            .send_message(Bytes::from(r#"{"session_id":"sess-b"}"#))
            .await
            .unwrap();
        pty_b.send(Bytes::from("hello-b")).await.unwrap();
        assert_eq!(
            pty_b.recv().await.unwrap().unwrap(),
            Bytes::from(r#"{"session_id":"sess-b"}"#)
        );
        assert_eq!(pty_b.recv().await.unwrap().unwrap(), Bytes::from("hello-b"));
        let _ = pty_b.finish().await;

        // Close Client B cleanly; hub drops to 0 clients while keeping upstream warm!
        mux_b.close().await;
        let _ = serve_b.await;
        assert_eq!(hub.active_clients(), 0);
        assert!(!hub.is_upstream_closed());

        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn client_crash_cancels_only_crashed_sessions_and_sole_client_can_shutdown() {
        let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));
        let cancelled = Arc::new(StdMutex::new(Vec::<String>::new()));
        let cancelled_for_guest = Arc::clone(&cancelled);

        let gm = Arc::clone(&guest_mux);
        let guest_task = tokio::spawn(async move {
            let stream = gm.accept_stream().await.unwrap();
            let (rd, wr) = stream.split();
            while let Ok(Some(env)) = rd.recv_control().await {
                match env.payload {
                    ControlMessage::StartSession { session_id, .. } => {
                        let _ = wr
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::SessionStarted {
                                    session_id,
                                    pid: 99,
                                },
                            ))
                            .await;
                    }
                    ControlMessage::CancelSession { session_id } => {
                        cancelled_for_guest.lock().unwrap().push(session_id.clone());
                    }
                    ControlMessage::Shutdown { .. } => {
                        let _ = wr
                            .send_control(&ControlEnvelope::new(
                                1_000_001,
                                ControlMessage::SessionProjectionDrained {
                                    session_id: "__shutdown_ready__".into(),
                                    synced_chunks: 0,
                                    synced_files: 0,
                                },
                            ))
                            .await;
                        // Immediately close upstream mux right after writing __shutdown_ready__
                        // (reproducing P1-7 race where accept_stream() ends before control drain).
                        break;
                    }
                    _ => {}
                }
            }
            gm.close().await;
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(64 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let hub_a = Arc::clone(&hub);
        let hub_b = Arc::clone(&hub);
        let serve_a = tokio::spawn(async move { hub_a.serve_client(hub_a_io).await });
        let serve_b = tokio::spawn(async move { hub_b.serve_client(hub_b_io).await });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        ctrl_a
            .send_control(&ControlEnvelope::new(1, sample_start_session("crash-a")))
            .await
            .unwrap();
        ctrl_b
            .send_control(&ControlEnvelope::new(1, sample_start_session("live-b")))
            .await
            .unwrap();
        let _ = ctrl_a.recv_control().await.unwrap().unwrap();
        let _ = ctrl_b.recv_control().await.unwrap().unwrap();

        // Crash Client A without exiting `crash-a`.
        mux_a.close().await;
        let _ = serve_a.await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(cancelled.lock().unwrap().as_slice(), &["crash-a"]);

        // Now Client B is the sole remaining client: explicit Shutdown succeeds and
        // `__shutdown_ready__` MUST survive immediate upstream mux closure (P1-7)!
        ctrl_b
            .send_control(&ControlEnvelope::new(
                2,
                ControlMessage::Shutdown {
                    grace_ms: 500,
                    fstrim: false,
                },
            ))
            .await
            .unwrap();
        let ready = ctrl_b.recv_control().await.unwrap().unwrap();
        assert!(matches!(
            ready.payload,
            ControlMessage::SessionProjectionDrained { ref session_id, .. }
                if session_id == "__shutdown_ready__"
        ));

        let _ = serve_b.await;
        let _ = guest_task.await;
        assert!(hub.is_upstream_closed());
    }

    #[tokio::test]
    async fn auxiliary_channels_enforce_session_ownership_and_reject_unknown_sessions() {
        // Regression test for P1-3: StatusPush, InboxPush, SessionSync, and Pty/Exec/NetFrame
        // MUST reject cross-client AND unknown session IDs while allowing legitimate
        // VM-level recovery (`SessionSyncRequest`).
        let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));
        let upstream_seen = Arc::new(StdMutex::new(Vec::<String>::new()));
        let seen_for_guest = Arc::clone(&upstream_seen);

        let gm = Arc::clone(&guest_mux);
        let guest_task = tokio::spawn(async move {
            while let Some(stream) = gm.accept_stream().await {
                let seen = Arc::clone(&seen_for_guest);
                match stream.channel() {
                    ChannelKind::Control => {
                        tokio::spawn(async move {
                            while let Ok(Some(env)) = stream.recv_control().await {
                                if let ControlMessage::StartSession { session_id, .. } = env.payload
                                {
                                    let _ = stream
                                        .send_control(&ControlEnvelope::new(
                                            env.id,
                                            ControlMessage::SessionStarted {
                                                session_id,
                                                pid: 10,
                                            },
                                        ))
                                        .await;
                                }
                            }
                        });
                    }
                    ChannelKind::StatusPush => {
                        tokio::spawn(async move {
                            while let Ok(Some(env)) = stream.recv_control().await {
                                if let ControlMessage::StatusSnapshot { session_id, .. } =
                                    env.payload
                                {
                                    seen.lock().unwrap().push(format!("status:{session_id}"));
                                }
                            }
                        });
                    }
                    ChannelKind::InboxPush => {
                        tokio::spawn(async move {
                            while let Ok(Some(env)) = stream.recv_control().await {
                                match env.payload {
                                    ControlMessage::InboxPurge { session_id } => {
                                        seen.lock()
                                            .unwrap()
                                            .push(format!("inbox-purge:{session_id}"));
                                    }
                                    ControlMessage::InboxDeliver { session_id, .. } => {
                                        seen.lock()
                                            .unwrap()
                                            .push(format!("inbox-deliver:{session_id}"));
                                        let _ = stream
                                            .send_control(&ControlEnvelope::new(
                                                env.id,
                                                ControlMessage::InboxDeliverAck {
                                                    session_id,
                                                    guest_path: "/tmp/inbox/ok".into(),
                                                    ok: true,
                                                    error: None,
                                                },
                                            ))
                                            .await;
                                    }
                                    _ => {}
                                }
                            }
                        });
                    }
                    ChannelKind::SessionSync => {
                        tokio::spawn(async move {
                            while let Ok(Some(env)) = stream.recv_control().await {
                                match env.payload {
                                    ControlMessage::SessionProjectionWatch {
                                        session_id, ..
                                    } => {
                                        seen.lock().unwrap().push(format!("watch:{session_id}"));
                                    }
                                    ControlMessage::SessionSyncRequest { provider, .. } => {
                                        seen.lock().unwrap().push(format!("sync-req:{provider}"));
                                        let _ = stream
                                            .send_control(&ControlEnvelope::new(
                                                env.id,
                                                ControlMessage::SessionProjectionDrained {
                                                    session_id: "__phantom_recovery__".into(),
                                                    synced_chunks: 0,
                                                    synced_files: 0,
                                                },
                                            ))
                                            .await;
                                    }
                                    _ => {}
                                }
                            }
                        });
                    }
                    ChannelKind::Pty => {
                        tokio::spawn(async move {
                            if let Ok(Some(bind)) = stream.recv().await {
                                seen.lock()
                                    .unwrap()
                                    .push(format!("pty:{}", String::from_utf8_lossy(&bind)));
                            }
                        });
                    }
                    _ => {}
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(64 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let serve_b = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_b_io).await }
        });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        ctrl_a
            .send_control(&ControlEnvelope::new(1, sample_start_session("owned-a")))
            .await
            .unwrap();
        let _ = ctrl_a.recv_control().await.unwrap().unwrap();
        ctrl_b
            .send_control(&ControlEnvelope::new(1, sample_start_session("owned-b")))
            .await
            .unwrap();
        let _ = ctrl_b.recv_control().await.unwrap().unwrap();

        // 1. Client A tries to bind Pty to unknown session AND to Client B's session -> both cancelled!
        for bad_sid in ["unknown-sess", "owned-b"] {
            let pty = mux_a.open_stream(ChannelKind::Pty).await.unwrap();
            pty.send_message(Bytes::from(format!("{{\"session_id\":\"{bad_sid}\"}}")))
                .await
                .unwrap();
            let res = pty.recv().await;
            assert!(
                !matches!(res, Ok(Some(_))),
                "Pty bind to '{bad_sid}' MUST be cancelled fail-closed"
            );
        }

        // 2. Client A tries StatusPush targeting Client B's session -> E_SESSION_OWNERSHIP!
        let st_a = mux_a.open_stream(ChannelKind::StatusPush).await.unwrap();
        st_a.send_control(&ControlEnvelope::new(
            10,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "owned-b".into(),
                lease_generation: 1,
                sequence: 1,
                updated_at_unix: 100,
                expires_at_unix: None,
                stale: false,
                account_label: "spoof".into(),
                workspace_label: "ws".into(),
                platform: "linux".into(),
                account_type: "oauth".into(),
                auth_mode: "gateway".into(),
                payload_json: serde_json::json!({}),
            },
        ))
        .await
        .unwrap();
        let st_err = st_a.recv_control().await.unwrap().unwrap();
        assert_eq!(st_err.id, 10);
        assert!(matches!(
            st_err.payload,
            ControlMessage::Error { ref code, .. } if code == "E_SESSION_OWNERSHIP"
        ));

        // 3. Client A tries InboxPurge targeting Client B's session -> E_SESSION_OWNERSHIP!
        let inbox_a = mux_a.open_stream(ChannelKind::InboxPush).await.unwrap();
        inbox_a
            .send_control(&ControlEnvelope::new(
                11,
                ControlMessage::InboxPurge {
                    session_id: "owned-b".into(),
                },
            ))
            .await
            .unwrap();
        let inbox_err = inbox_a.recv_control().await.unwrap().unwrap();
        assert_eq!(inbox_err.id, 11);
        assert!(matches!(
            inbox_err.payload,
            ControlMessage::Error { ref code, .. } if code == "E_SESSION_OWNERSHIP"
        ));

        // 4. Client A tries SessionProjectionWatch on Client B's session -> E_SESSION_OWNERSHIP!
        let sync_bad = mux_a.open_stream(ChannelKind::SessionSync).await.unwrap();
        sync_bad
            .send_control(&ControlEnvelope::new(
                12,
                ControlMessage::SessionProjectionWatch {
                    session_id: "owned-b".into(),
                    account_key: "acct".into(),
                    provider: "claude".into(),
                },
            ))
            .await
            .unwrap();
        let sync_err = sync_bad.recv_control().await.unwrap().unwrap();
        assert_eq!(sync_err.id, 12);
        assert!(matches!(
            sync_err.payload,
            ControlMessage::Error { ref code, .. } if code == "E_SESSION_OWNERSHIP"
        ));

        // 5. Legitimate VM-level `__phantom_recovery__` SessionSyncRequest still succeeds!
        let sync_rec = mux_a.open_stream(ChannelKind::SessionSync).await.unwrap();
        sync_rec
            .send_control(&ControlEnvelope::new(
                13,
                ControlMessage::SessionSyncRequest {
                    account_key: "acct".into(),
                    provider: "__phantom_recovery__".into(),
                    since_generation: 0,
                },
            ))
            .await
            .unwrap();
        let rec_reply = sync_rec.recv_control().await.unwrap().unwrap();
        assert_eq!(rec_reply.id, 13);
        assert!(matches!(
            rec_reply.payload,
            ControlMessage::SessionProjectionDrained { ref session_id, .. }
                if session_id == "__phantom_recovery__"
        ));

        // Confirm NONE of the cross-client/unknown attempts ever reached upstream!
        tokio::time::sleep(Duration::from_millis(25)).await;
        let seen = upstream_seen.lock().unwrap().clone();
        assert_eq!(seen, vec!["sync-req:__phantom_recovery__".to_string()]);

        mux_a.close().await;
        mux_b.close().await;
        let _ = serve_a.await;
        let _ = serve_b.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn duplicate_start_session_from_owner_preserves_live_ownership_and_crash_cancel() {
        // Regression test for P1-4: duplicate StartSession from the SAME client
        // MUST be rejected locally without deleting live ownership or crash-cancel.
        let (hub_up_io, guest_io) = tokio::io::duplex(128 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));
        let start_count = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(StdMutex::new(Vec::<String>::new()));

        let gm = Arc::clone(&guest_mux);
        let sc = Arc::clone(&start_count);
        let cc = Arc::clone(&cancelled);
        let guest_task = tokio::spawn(async move {
            let ctrl = gm.accept_stream().await.unwrap();
            let (rd, wr) = ctrl.split();
            while let Ok(Some(env)) = rd.recv_control().await {
                match env.payload {
                    ControlMessage::StartSession { session_id, .. } => {
                        sc.fetch_add(1, Ordering::SeqCst);
                        let _ = wr
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::SessionStarted {
                                    session_id,
                                    pid: 77,
                                },
                            ))
                            .await;
                    }
                    ControlMessage::CancelSession { session_id } => {
                        cc.lock().unwrap().push(session_id);
                    }
                    _ => {}
                }
            }
        });

        let (cli_io, hub_io) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_io).await }
        });

        let mux = StreamMux::new_client(cli_io);
        let ctrl = mux.open_stream(ChannelKind::Control).await.unwrap();

        ctrl.send_control(&ControlEnvelope::new(1, sample_start_session("dup-1")))
            .await
            .unwrap();
        let ok = ctrl.recv_control().await.unwrap().unwrap();
        assert!(matches!(ok.payload, ControlMessage::SessionStarted { .. }));

        // Same client sends duplicate StartSession("dup-1") -> rejected locally with E_DUPLICATE_SESSION!
        ctrl.send_control(&ControlEnvelope::new(2, sample_start_session("dup-1")))
            .await
            .unwrap();
        let dup_err = ctrl.recv_control().await.unwrap().unwrap();
        assert_eq!(dup_err.id, 2);
        assert!(matches!(
            dup_err.payload,
            ControlMessage::Error { ref code, .. } if code == "E_DUPLICATE_SESSION"
        ));
        assert_eq!(
            start_count.load(Ordering::SeqCst),
            1,
            "duplicate StartSession must be rejected locally without disturbing upstream"
        );

        // Crashing client MUST still cancel the original live "dup-1" session!
        mux.close().await;
        let _ = serve.await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(cancelled.lock().unwrap().as_slice(), &["dup-1"]);

        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn overlapping_guest_event_id_and_delayed_hello_fence_never_collide_or_evict() {
        // Regression test for P1-5:
        // 1. Guest emits SessionExited with id == 1_000_000 WHILE a client has an
        //    in-flight Hello fence whose upstream_req_id IS ALSO 1_000_000!
        // 2. Thousands of fire-and-forget PtyResize frames follow while Hello(1_000_000)
        //    is still delayed; the Hello fence correlation MUST NOT be evicted!
        let (hub_up_io, guest_io) = tokio::io::duplex(512 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        // Jump allocator so the very first upstream request after StartSession lands on 1_000_000!
        hub.set_next_upstream_req_id_for_test(999_999);
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));

        let release_fence = Arc::new(Notify::new());
        let release_for_guest = Arc::clone(&release_fence);

        let gm = Arc::clone(&guest_mux);
        let guest_task = tokio::spawn(async move {
            let ctrl = gm.accept_stream().await.unwrap();
            let (rd, wr) = ctrl.split();
            let mut delayed_hello_id: Option<u64> = None;
            let mut resize_count = 0usize;
            while let Ok(Some(env)) = rd.recv_control().await {
                match env.payload {
                    ControlMessage::StartSession { session_id, .. } => {
                        let _ = wr
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::SessionStarted {
                                    session_id,
                                    pid: 55,
                                },
                            ))
                            .await;
                    }
                    ControlMessage::Hello { .. } => {
                        assert_eq!(env.id, 1_000_000);
                        delayed_hello_id = Some(env.id);
                        // Emit BOTH an unsolicited SessionSyncChunk (like `replicate_final_deltas()`)
                        // AND an unsolicited SessionExited for Client A with the EXACT
                        // SAME id (1_000_000) as Client B's pending Hello fence!
                        let _ = wr
                            .send_control(&ControlEnvelope::new(
                                1_000_000,
                                ControlMessage::SessionSyncChunk {
                                    account_key: "acct".into(),
                                    provider: "claude".into(),
                                    kind: crate::messages::SyncArtifactKind::Transcript,
                                    rel_path: "final.jsonl".into(),
                                    generation: 1,
                                    offset: 0,
                                    total_bytes: Some(0),
                                    sha256_hex: "0".repeat(64),
                                    data_b64: String::new(),
                                    eof: true,
                                },
                            ))
                            .await;
                        let _ = wr
                            .send_control(&ControlEnvelope::new(
                                1_000_000,
                                ControlMessage::SessionExited {
                                    session_id: "sess-a".into(),
                                    exit_code: 0,
                                    signal: None,
                                    stderr: None,
                                },
                            ))
                            .await;
                    }
                    ControlMessage::PtyResize { .. } => {
                        resize_count += 1;
                        if resize_count == 5_000 {
                            release_for_guest.notify_one();
                            if let Some(hid) = delayed_hello_id.take() {
                                let _ = wr
                                    .send_control(&ControlEnvelope::new(
                                        hid,
                                        ControlMessage::HelloAck {
                                            vm_epoch: 1,
                                            guest_version: "fenced".into(),
                                            capabilities: vec![],
                                        },
                                    ))
                                    .await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(256 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let serve_b = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_b_io).await }
        });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        // Upstream req_id = 999_999: Client A starts sess-a.
        ctrl_a
            .send_control(&ControlEnvelope::new(10, sample_start_session("sess-a")))
            .await
            .unwrap();
        let st_a = ctrl_a.recv_control().await.unwrap().unwrap();
        assert_eq!(st_a.id, 10);

        // Upstream req_id = 1_000_000: Client B sends delayed Hello fence (client_req_id = 777).
        ctrl_b
            .send_control(&ControlEnvelope::new(
                777,
                ControlMessage::Hello {
                    protocol_version: 1,
                    vm_epoch: 0,
                    account_key: "acct".into(),
                    client_nonce: "fence".into(),
                },
            ))
            .await
            .unwrap();

        // Client A receives its unsolicited SessionExited(id=1_000_000) without stealing Client B's fence!
        let exited_a = tokio::time::timeout(Duration::from_secs(3), ctrl_a.recv_control())
            .await
            .expect("SessionExited timeout")
            .unwrap()
            .unwrap();
        assert!(matches!(
            exited_a.payload,
            ControlMessage::SessionExited { ref session_id, .. } if session_id == "sess-a"
        ));

        // Flood 5,000 fire-and-forget PtyResize frames (> MAX_FIRE_AND_FORGET_PENDING)
        // while Client B's Hello fence is STILL unresolved!
        for i in 0..5_000u64 {
            ctrl_a
                .send_control(&ControlEnvelope::new(
                    100 + i,
                    ControlMessage::PtyResize {
                        session_id: "sess-a".into(),
                        cols: 120,
                        rows: 40,
                    },
                ))
                .await
                .unwrap();
        }
        release_fence.notified().await;

        // Client B STILL receives its HelloAck with its exact original client_req_id = 777!
        let fence_ack = tokio::time::timeout(Duration::from_secs(3), ctrl_b.recv_control())
            .await
            .expect("HelloAck fence timeout")
            .unwrap()
            .unwrap();
        assert_eq!(fence_ack.id, 777);
        assert!(matches!(
            fence_ack.payload,
            ControlMessage::HelloAck { ref guest_version, .. } if guest_version == "fenced"
        ));

        mux_a.close().await;
        mux_b.close().await;
        let _ = serve_a.await;
        let _ = serve_b.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn stalled_client_does_not_block_sibling_control_delivery() {
        // Regression test for P1-6: Client A floods replies and NEVER reads its
        // control stream (exhausting its bounded queue), yet Client B continues
        // receiving HelloAck promptly without stalling!
        let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));

        let gm = Arc::clone(&guest_mux);
        let guest_task = tokio::spawn(async move {
            let ctrl = gm.accept_stream().await.unwrap();
            let (rd, wr) = ctrl.split();
            while let Ok(Some(env)) = rd.recv_control().await {
                if let ControlMessage::Hello { client_nonce, .. } = env.payload {
                    let _ = wr
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::HelloAck {
                                vm_epoch: 1,
                                guest_version: format!("v:{client_nonce}"),
                                capabilities: vec!["x".repeat(4096)],
                            },
                        ))
                        .await;
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(8 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let serve_b = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_b_io).await }
        });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        // Client A sends 400 Hello requests (> CLIENT_CONTROL_QUEUE_CAPACITY) and NEVER reads replies!
        for i in 1..=400u64 {
            if ctrl_a
                .send_control(&ControlEnvelope::new(
                    i,
                    ControlMessage::Hello {
                        protocol_version: 1,
                        vm_epoch: 0,
                        account_key: "acct".into(),
                        client_nonce: format!("slow-{i}"),
                    },
                ))
                .await
                .is_err()
            {
                break;
            }
        }

        // Client B MUST still get its HelloAck quickly (well under CLIENT_CONTROL_WRITE_TIMEOUT)!
        ctrl_b
            .send_control(&ControlEnvelope::new(
                42,
                ControlMessage::Hello {
                    protocol_version: 1,
                    vm_epoch: 0,
                    account_key: "acct".into(),
                    client_nonce: "healthy-b".into(),
                },
            ))
            .await
            .unwrap();
        let ack_b = tokio::time::timeout(Duration::from_secs(2), ctrl_b.recv_control())
            .await
            .expect("healthy sibling Client B MUST NOT stall behind slow Client A")
            .unwrap()
            .unwrap();
        assert_eq!(ack_b.id, 42);
        assert!(matches!(
            ack_b.payload,
            ControlMessage::HelloAck { ref guest_version, .. } if guest_version == "v:healthy-b"
        ));

        mux_a.close().await;
        mux_b.close().await;
        let _ = serve_a.await;
        let _ = serve_b.await;
        hub.close().await;
        guest_task.abort();
    }

    #[test]
    fn pending_request_table_rejects_excess_without_evicting_unresolved_and_reaps_completed() {
        // Regression test for P1-5: genuinely in-flight reply-expecting requests
        // fail fast at MAX_PENDING_REQUESTS without evicting earlier correlations,
        // and completed replies free their slot immediately.
        let mut st = HubState::new();
        for i in 1..=(MAX_PENDING_REQUESTS as u64) {
            assert!(
                st.try_record_pending(i, 1, i, true, false, None).is_ok(),
                "slot {i} should be accepted"
            );
        }
        assert_eq!(st.reply_pending_count, MAX_PENDING_REQUESTS);

        // Next in-flight request MUST fail fast rather than evicting request #1!
        assert!(
            st.try_record_pending(
                (MAX_PENDING_REQUESTS as u64) + 1,
                1,
                99_999,
                true,
                false,
                None
            )
            .is_err()
        );
        assert!(
            st.pending_requests.contains_key(&1),
            "earliest unresolved correlation MUST never be evicted"
        );

        // Removing completed request #1 frees capacity for a new request cleanly.
        let removed = st.remove_pending(1).expect("request #1 present");
        assert_eq!(removed.client_req_id, 1);
        assert_eq!(st.reply_pending_count, MAX_PENDING_REQUESTS - 1);
        assert!(
            st.try_record_pending(
                (MAX_PENDING_REQUESTS as u64) + 1,
                1,
                99_999,
                true,
                false,
                None
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn finished_client_and_reverse_stream_tasks_are_reaped_boundedly() {
        // Regression test for P2-1: long-running sessions opening many short-lived
        // client PTY streams and guest reverse Gateway streams MUST reap finished
        // JoinHandles so task bookkeeping stays O(concurrent), not O(historical).
        let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
        let hub = VmMuxHub::new(StreamMux::new_client(hub_up_io));
        let guest_mux = Arc::new(StreamMux::new_server(guest_io));

        let gm = Arc::clone(&guest_mux);
        let guest_task = tokio::spawn(async move {
            while let Some(stream) = gm.accept_stream().await {
                let gm_inner = Arc::clone(&gm);
                match stream.channel() {
                    ChannelKind::Control => {
                        tokio::spawn(async move {
                            while let Ok(Some(env)) = stream.recv_control().await {
                                if let ControlMessage::StartSession { session_id, .. } = env.payload
                                {
                                    let _ = stream
                                        .send_control(&ControlEnvelope::new(
                                            env.id,
                                            ControlMessage::SessionStarted {
                                                session_id,
                                                pid: 11,
                                            },
                                        ))
                                        .await;
                                }
                            }
                        });
                    }
                    ChannelKind::Pty => {
                        tokio::spawn(async move {
                            if let Ok(Some(_bind)) = stream.recv().await {
                                let _ = stream.finish().await;
                            }
                            if let Ok(gw) = gm_inner.open_stream(ChannelKind::Gateway).await {
                                let _ = gw
                                    .send_message(Bytes::from(r#"{"session_id":"reap-s1"}"#))
                                    .await;
                                let _ = gw.finish().await;
                                let _ = gw.recv().await;
                            }
                        });
                    }
                    _ => {}
                }
            }
        });

        let (cli_io, hub_io) = tokio::io::duplex(128 * 1024);
        let serve = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_io).await }
        });

        let mux = StreamMux::new_client(cli_io);
        let ctrl = mux.open_stream(ChannelKind::Control).await.unwrap();
        ctrl.send_control(&ControlEnvelope::new(1, sample_start_session("reap-s1")))
            .await
            .unwrap();
        let _ = ctrl.recv_control().await.unwrap().unwrap();

        for _ in 0..40 {
            let pty = mux.open_stream(ChannelKind::Pty).await.unwrap();
            pty.send_message(Bytes::from(r#"{"session_id":"reap-s1"}"#))
                .await
                .unwrap();
            let _ = pty.finish().await;
            let _ = pty.recv().await;

            let gw = mux.accept_stream().await.unwrap();
            let _ = gw.recv().await;
            let _ = gw.finish().await;
            let _ = gw.recv().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Open one more cycle to trigger lazy reaping of the last batch, then inspect counts.
        let pty_last = mux.open_stream(ChannelKind::Pty).await.unwrap();
        pty_last
            .send_message(Bytes::from(r#"{"session_id":"reap-s1"}"#))
            .await
            .unwrap();
        let _ = pty_last.finish().await;
        let _ = pty_last.recv().await;
        let gw_last = mux.accept_stream().await.unwrap();
        let _ = gw_last.recv().await;
        let _ = gw_last.finish().await;
        let _ = gw_last.recv().await;

        let (client_tasks_len, reverse_tasks_len) = {
            let st = hub.state.lock().unwrap();
            let c_len = st.clients.values().map(|s| s.tasks.len()).sum::<usize>();
            (c_len, st.reverse_tasks.len())
        };
        assert!(
            client_tasks_len <= 4,
            "finished client stream tasks must be reaped (got {client_tasks_len} after 41 streams)"
        );
        assert!(
            reverse_tasks_len <= 4,
            "finished reverse stream tasks must be reaped (got {reverse_tasks_len} after 41 streams)"
        );

        mux.close().await;
        let _ = serve.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn error_before_delayed_exit_keeps_cancelling_reservation_until_exit_consumed() {
        let (hub_io, guest_io) = tokio::io::duplex(64 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);

        let (release_exit_tx, release_exit_rx) = tokio::sync::oneshot::channel::<()>();
        let (cancel_replied_tx, cancel_replied_rx) = tokio::sync::oneshot::channel::<()>();

        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::new_server(guest_io);
            let ctrl = gmux.accept_stream().await.unwrap();
            let mut release_exit_rx = Some(release_exit_rx);
            let mut cancel_replied_tx = Some(cancel_replied_tx);
            while let Ok(Some(env)) = ctrl.recv_control().await {
                match env.payload {
                    ControlMessage::StartSession { session_id, .. } => {
                        let _ = ctrl
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::SessionStarted {
                                    session_id,
                                    pid: 4242,
                                },
                            ))
                            .await;
                    }
                    ControlMessage::CancelSession { session_id } => {
                        // Simulate `berth-guestd` removing session right before `CancelSession`
                        // arrives, replying `E_CANCEL_SESSION` BEFORE delayed `SessionExited`!
                        let _ = ctrl
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::Error {
                                    code: "E_CANCEL_SESSION".into(),
                                    message: "unknown session".into(),
                                },
                            ))
                            .await;
                        if let Some(tx) = cancel_replied_tx.take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release_exit_rx.take() {
                            let _ = rx.await;
                            let _ = ctrl
                                .send_control(&ControlEnvelope::new(
                                    1_000_001,
                                    ControlMessage::SessionExited {
                                        session_id,
                                        exit_code: 0,
                                        signal: None,
                                        stderr: None,
                                    },
                                ))
                                .await;
                        }
                    }
                    _ => {}
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(64 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let serve_b = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_b_io).await }
        });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        // Client A starts `race-sid` and confirms SessionStarted (`Live`).
        ctrl_a
            .send_control(&ControlEnvelope::new(1, sample_start_session("race-sid")))
            .await
            .unwrap();
        let started_a = ctrl_a.recv_control().await.unwrap().unwrap();
        assert!(matches!(
            started_a.payload,
            ControlMessage::SessionStarted { .. }
        ));

        // Client A crashes/disconnects -> hub queues `CancelSession` -> guestd replies
        // `E_CANCEL_SESSION` BEFORE delayed `SessionExited`!
        mux_a.close().await;
        let _ = serve_a.await;
        cancel_replied_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Client B tries to reuse `race-sid` while delayed `SessionExited` is still in flight ->
        // MUST be rejected with `E_DUPLICATE_SESSION` so delayed exit cannot poison B!
        ctrl_b
            .send_control(&ControlEnvelope::new(1, sample_start_session("race-sid")))
            .await
            .unwrap();
        let rej_b = ctrl_b.recv_control().await.unwrap().unwrap();
        assert!(
            matches!(rej_b.payload, ControlMessage::Error { ref code, .. } if code == "E_DUPLICATE_SESSION"),
            "replacement session MUST stay blocked until delayed SessionExited arrives: {:?}",
            rej_b.payload
        );

        // Now release the delayed `SessionExited` -> hub consumes it and frees `race-sid`!
        let _ = release_exit_tx.send(());
        tokio::time::sleep(Duration::from_millis(30)).await;

        ctrl_b
            .send_control(&ControlEnvelope::new(2, sample_start_session("race-sid")))
            .await
            .unwrap();
        let started_b = ctrl_b.recv_control().await.unwrap().unwrap();
        assert!(
            matches!(started_b.payload, ControlMessage::SessionStarted { .. }),
            "replacement session must succeed cleanly after delayed exit is consumed: {:?}",
            started_b.payload
        );

        mux_b.close().await;
        let _ = serve_b.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn oversized_remapped_control_envelope_returns_local_error_without_closing_sibling() {
        let (hub_io, guest_io) = tokio::io::duplex(512 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);
        // Jump upstream req ID to 10 so a client id=1 envelope at exact MAX_CONTROL_JSON_BYTES
        // expands by +1 byte upon remapping (`"id":1` -> `"id":10`) and exceeds the cap.
        hub.set_next_upstream_req_id_for_test(10);

        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::new_server(guest_io);
            let ctrl = gmux.accept_stream().await.unwrap();
            while let Ok(Some(env)) = ctrl.recv_control().await {
                if let ControlMessage::Hello { client_nonce, .. } = env.payload {
                    let _ = ctrl
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::HelloAck {
                                vm_epoch: 1,
                                guest_version: format!("ok:{client_nonce}"),
                                capabilities: vec![],
                            },
                        ))
                        .await;
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(512 * 1024);
        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let serve_b = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_b_io).await }
        });

        let mux_a = StreamMux::new_client(cli_a_io);
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        // Construct a Hello envelope with id=1 whose serialized JSON size is EXACTLY MAX_CONTROL_JSON_BYTES.
        let base_env = ControlEnvelope::new(
            1,
            ControlMessage::Hello {
                protocol_version: 1,
                vm_epoch: 0,
                account_key: "acct".into(),
                client_nonce: String::new(),
            },
        );
        let base_len = base_env.encode_json_bytes().unwrap().len();
        let pad_len = crate::messages::MAX_CONTROL_JSON_BYTES - base_len;
        let boundary_env = ControlEnvelope::new(
            1,
            ControlMessage::Hello {
                protocol_version: 1,
                vm_epoch: 0,
                account_key: "acct".into(),
                client_nonce: "a".repeat(pad_len),
            },
        );
        assert_eq!(
            boundary_env.encode_json_bytes().unwrap().len(),
            crate::messages::MAX_CONTROL_JSON_BYTES
        );

        ctrl_a.send_control(&boundary_env).await.unwrap();
        let reply_a = ctrl_a.recv_control().await.unwrap().unwrap();
        assert_eq!(reply_a.id, 1);
        assert!(
            matches!(reply_a.payload, ControlMessage::Error { ref code, .. } if code == "E_CONTROL_FRAME_TOO_LARGE"),
            "oversized remapped envelope must return local E_CONTROL_FRAME_TOO_LARGE error: {:?}",
            reply_a.payload
        );
        assert!(
            !hub.is_upstream_closed(),
            "local remapping size error MUST NOT close upstream hub"
        );

        // Healthy sibling Client B MUST still work cleanly!
        ctrl_b
            .send_control(&ControlEnvelope::new(
                7,
                ControlMessage::Hello {
                    protocol_version: 1,
                    vm_epoch: 0,
                    account_key: "acct".into(),
                    client_nonce: "sibling-ok".into(),
                },
            ))
            .await
            .unwrap();
        let ack_b = ctrl_b.recv_control().await.unwrap().unwrap();
        assert_eq!(ack_b.id, 7);
        assert!(matches!(
            ack_b.payload,
            ControlMessage::HelloAck { ref guest_version, .. } if guest_version == "ok:sibling-ok"
        ));

        mux_a.close().await;
        mux_b.close().await;
        let _ = serve_a.await;
        let _ = serve_b.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn forwarding_non_shutdown_message_during_shutdown_keeps_admissions_closed() {
        let (hub_io, guest_io) = tokio::io::duplex(64 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);

        let (saw_sync_ack_tx, saw_sync_ack_rx) = tokio::sync::oneshot::channel::<()>();
        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::new_server(guest_io);
            let ctrl = gmux.accept_stream().await.unwrap();
            let mut saw_sync_ack_tx = Some(saw_sync_ack_tx);
            while let Ok(Some(env)) = ctrl.recv_control().await {
                if matches!(env.payload, ControlMessage::SessionSyncAck { .. })
                    && let Some(tx) = saw_sync_ack_tx.take()
                {
                    let _ = tx.send(());
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let mux_a = StreamMux::new_client(cli_a_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();

        // Sole client sends Shutdown -> hub marks `shutting_down = true`.
        ctrl_a
            .send_control(&ControlEnvelope::new(
                1,
                ControlMessage::Shutdown {
                    grace_ms: 5000,
                    fstrim: false,
                },
            ))
            .await
            .unwrap();
        // Immediately follow with a non-shutdown control message (`SessionSyncAck`) while
        // Shutdown is draining -> MUST NOT clear `shutting_down`!
        ctrl_a
            .send_control(&ControlEnvelope::new(
                2,
                ControlMessage::SessionSyncAck {
                    generation: 1,
                    offset: 64,
                    durable: true,
                },
            ))
            .await
            .unwrap();
        saw_sync_ack_rx.await.unwrap();

        assert!(
            hub.is_shutting_down(),
            "forwarding SessionSyncAck during graceful Shutdown must keep shutting_down=true"
        );
        // A new sibling attempting to attach MUST be rejected with MuxClosed.
        let (_cli_b_io, hub_b_io) = tokio::io::duplex(4096);
        let attach_err = hub
            .serve_client(hub_b_io)
            .await
            .expect_err("admissions must stay closed while Shutdown is in progress");
        assert!(matches!(attach_err, ProtocolError::MuxClosed));

        mux_a.close().await;
        let _ = serve_a.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn aux_stream_propagates_upstream_eof_promptly_while_client_write_open() {
        // Regression test for Round 10 P2-1: when the guest closes an auxiliary
        // envelope stream (e.g. SessionSync) FIRST while the client keeps its
        // write half open, the hub MUST propagate FIN to the client immediately!
        let (hub_io, guest_io) = tokio::io::duplex(64 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);

        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::new_server(guest_io);
            let mut held_ctrl = None;
            let aux = loop {
                let s = gmux.accept_stream().await.unwrap();
                if s.channel() == ChannelKind::SessionSync {
                    break s;
                }
                held_ctrl = Some(s);
            };
            let _keep_ctrl = held_ctrl;
            let req = aux.recv_control().await.unwrap().unwrap();
            assert!(matches!(
                req.payload,
                ControlMessage::SessionSyncRequest { .. }
            ));
            // Guest replies once and IMMEDIATELY sends FIN (closes write half)
            // without waiting for client FIN.
            aux.send_control(&ControlEnvelope::new(
                req.id,
                ControlMessage::SessionSyncAck {
                    generation: 1,
                    offset: 128,
                    durable: true,
                },
            ))
            .await
            .unwrap();
            aux.finish().await.unwrap();
            // Keep guest stream alive briefly so mux itself stays open.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (cli_io, hub_cli_io) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_cli_io).await }
        });
        let cli_mux = StreamMux::new_client(cli_io);
        let aux = cli_mux.open_stream(ChannelKind::SessionSync).await.unwrap();
        let (aux_rd, aux_wr) = aux.split();

        // Send one request and intentionally KEEP `aux_wr` open (no finish)!
        aux_wr
            .send_control(&ControlEnvelope::new(
                1,
                ControlMessage::SessionSyncRequest {
                    account_key: "acct-aux".to_string(),
                    provider: "claude".to_string(),
                    since_generation: 0,
                },
            ))
            .await
            .unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(2), aux_rd.recv_control())
            .await
            .expect("timed out waiting for aux reply")
            .unwrap()
            .expect("expected reply envelope");
        assert!(matches!(
            reply.payload,
            ControlMessage::SessionSyncAck { offset: 128, .. }
        ));

        // Client MUST promptly observe EOF (`Ok(None)`) while `aux_wr` is STILL OPEN!
        let eof = tokio::time::timeout(Duration::from_secs(2), aux_rd.recv_control())
            .await
            .expect(
                "aux stream MUST propagate upstream FIN promptly while client write half is open",
            )
            .unwrap();
        assert!(eof.is_none(), "expected prompt FIN/EOF, got {eof:?}");

        drop(aux_wr);
        cli_mux.close().await;
        let _ = serve.await;
        hub.close().await;
        guest_task.abort();
    }

    #[tokio::test]
    async fn reserved_client_blocks_sole_client_shutdown_until_committed_or_dropped() {
        // Regression test for Round 12 P2-1: a client reservation acquired before
        // sending `StreamReady` MUST block a concurrent client's `Shutdown` with
        // `E_VM_BUSY`, and dropping the reservation on handshake failure MUST
        // release the slot so subsequent `Shutdown` succeeds cleanly!
        let (hub_io, guest_io) = tokio::io::duplex(64 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);

        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::new_server(guest_io);
            let ctrl = gmux.accept_stream().await.unwrap();
            while let Ok(Some(env)) = ctrl.recv_control().await {
                if matches!(env.payload, ControlMessage::Shutdown { .. }) {
                    let _ = ctrl
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::SessionProjectionDrained {
                                session_id: "__shutdown_ready__".to_string(),
                                synced_chunks: 0,
                                synced_files: 0,
                            },
                        ))
                        .await;
                    let _ = ctrl.finish().await;
                    gmux.close().await;
                    break;
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let mux_a = StreamMux::new_client(cli_a_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();

        // Wait until Client A is admitted.
        while hub.active_clients() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Daemon reserves slot for Client B BEFORE sending `StreamReady`.
        let res_b = hub.reserve_client().expect("reserve_client for B");
        assert_eq!(hub.active_clients(), 2);

        // Client A attempts Shutdown while B is reserved -> MUST receive E_VM_BUSY!
        ctrl_a
            .send_control(&ControlEnvelope::new(
                10,
                ControlMessage::Shutdown {
                    grace_ms: 500,
                    fstrim: false,
                },
            ))
            .await
            .unwrap();
        let busy_resp = ctrl_a.recv_control().await.unwrap().unwrap();
        assert_eq!(busy_resp.id, 10);
        assert!(
            matches!(
                busy_resp.payload,
                ControlMessage::Error { ref code, .. } if code == "E_VM_BUSY"
            ),
            "reserved pending client MUST block Shutdown with E_VM_BUSY, got: {busy_resp:?}"
        );
        assert!(!hub.is_shutting_down());

        // Simulate Client B handshake failure -> dropping reservation releases slot cleanly.
        drop(res_b);
        assert_eq!(hub.active_clients(), 1);

        // Now sole Client A's Shutdown forwards to guest and receives `__shutdown_ready__`!
        ctrl_a
            .send_control(&ControlEnvelope::new(
                11,
                ControlMessage::Shutdown {
                    grace_ms: 500,
                    fstrim: false,
                },
            ))
            .await
            .unwrap();
        let ready = ctrl_a.recv_control().await.unwrap().unwrap();
        assert!(matches!(
            ready.payload,
            ControlMessage::SessionProjectionDrained { ref session_id, .. }
                if session_id == "__shutdown_ready__"
        ));

        mux_a.close().await;
        let _ = serve_a.await;
        hub.close().await;
        let _ = guest_task.await;
    }

    #[tokio::test]
    async fn hub_is_drained_and_idle_stays_false_until_control_reader_drains_and_clients_detach() {
        // Regression test for Round 13 P2-1: `is_drained_and_idle()` MUST stay
        // `false` while clients are still attached or terminal delivery is
        // draining, turning `true` ONLY after upstream finishes draining AND
        // all clients detach.
        let (hub_io, guest_io) = tokio::io::duplex(64 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);

        let (guest_send_tx, guest_send_rx) = tokio::sync::oneshot::channel::<()>();
        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::new_server(guest_io);
            let ctrl = gmux.accept_stream().await.unwrap();
            let env = ctrl.recv_control().await.unwrap().unwrap();
            let _ = guest_send_rx.await;
            ctrl.send_control(&ControlEnvelope::new(
                env.id,
                ControlMessage::SessionProjectionDrained {
                    session_id: "__shutdown_ready__".to_string(),
                    synced_chunks: 0,
                    synced_files: 0,
                },
            ))
            .await
            .unwrap();
            let _ = ctrl.finish().await;
            gmux.close().await;
        });

        let (cli_io, hub_cli_io) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_cli_io).await }
        });
        let cli_mux = StreamMux::new_client(cli_io);
        let ctrl = cli_mux.open_stream(ChannelKind::Control).await.unwrap();
        ctrl.send_control(&ControlEnvelope::new(
            1,
            ControlMessage::Shutdown {
                grace_ms: 500,
                fstrim: false,
            },
        ))
        .await
        .unwrap();

        while !hub.is_shutting_down() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !hub.is_drained_and_idle(),
            "shutting-down hub with attached client MUST NOT be marked drained/replaceable"
        );

        let _ = guest_send_tx.send(());
        let ready = ctrl.recv_control().await.unwrap().unwrap();
        assert!(matches!(
            ready.payload,
            ControlMessage::SessionProjectionDrained { ref session_id, .. }
                if session_id == "__shutdown_ready__"
        ));

        cli_mux.close().await;
        let _ = serve.await;
        let _ = guest_task.await;

        assert!(
            hub.is_drained_and_idle(),
            "hub MUST become drained_and_idle once terminal frames drained and all clients detached"
        );
        hub.close().await;
    }

    #[tokio::test]
    async fn hub_upstream_close_before_first_client_commits_never_wedges_replacement() {
        // Regression test for Round 14 P1-2: if upstream closes after the first
        // client reserves admission but BEFORE `serve_reserved_client()` starts
        // the control reader, `serve_reserved_client()` MUST fail cleanly, release
        // the reservation, and mark `is_drained_and_idle() == true` so daemons
        // immediately replace the dead hub instead of returning `Busy` forever!
        let (hub_io, guest_io) = tokio::io::duplex(64 * 1024);
        let upstream_mux = StreamMux::new_client(hub_io);
        let hub = VmMuxHub::new(upstream_mux);

        let reservation = hub.reserve_client().expect("initial reserve_client");
        assert_eq!(hub.active_clients(), 1);
        assert!(!hub.is_drained_and_idle());

        // Drop/close upstream BEFORE `serve_reserved_client()` ever runs!
        drop(guest_io);
        hub.upstream.close().await;
        assert!(hub.upstream.is_closed());
        // Reservation still held -> NOT idle yet.
        assert!(!hub.is_drained_and_idle());

        let (_cli_io, hub_cli_io) = tokio::io::duplex(64 * 1024);
        let err = hub
            .serve_reserved_client(reservation, hub_cli_io)
            .await
            .expect_err("closed upstream must fail serve_reserved_client");
        assert!(matches!(err, ProtocolError::MuxClosed));
        assert_eq!(hub.active_clients(), 0);
        assert!(
            hub.is_drained_and_idle(),
            "early upstream closure before control reader startup MUST leave hub drained_and_idle so daemons can replace it"
        );
    }

    #[tokio::test]
    async fn hub_close_does_not_deadlock_when_cleanup_client_blocked_on_upstream_credit() {
        // Regression test for Round 15 P1-2: exhaust upstream Control stream
        // flow-control credit while the guest stays connected without reading,
        // disconnect a client owning a live session so `cleanup_client()` blocks
        // trying to send `CancelSession` while holding `upstream_control.lock()`,
        // then call `hub.close()` -> BOTH `hub.close()` AND `serve_client` MUST
        // complete promptly without deadlocking!
        let (hub_io, guest_io) = tokio::io::duplex(4 * 1024);
        let upstream_mux = StreamMux::with_config(
            hub_io,
            MuxConfig {
                stream_window_bytes: 512,
                close_drain_timeout: Duration::from_millis(100),
                ..MuxConfig::client()
            },
        );
        let hub = VmMuxHub::new(upstream_mux);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::with_config(
                guest_io,
                MuxConfig {
                    stream_window_bytes: 512,
                    close_drain_timeout: Duration::from_millis(100),
                    ..MuxConfig::server()
                },
            );
            let ctrl = gmux.accept_stream().await.unwrap();
            let env = ctrl.recv_control().await.unwrap().unwrap();
            ctrl.send_control(&ControlEnvelope::new(
                env.id,
                ControlMessage::SessionStarted {
                    session_id: "sess-stalled".to_string(),
                    pid: 4242,
                },
            ))
            .await
            .unwrap();
            let _ = started_tx.send(());
            // Intentionally keep guest connected while NEVER reading again so
            // upstream flow-control credit stays exhausted!
            let _ = hold_rx.await;
        });

        let (cli_io, hub_cli_io) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_cli_io).await }
        });
        let cli_mux = StreamMux::new_client(cli_io);
        let ctrl = cli_mux.open_stream(ChannelKind::Control).await.unwrap();
        ctrl.send_control(&ControlEnvelope::new(
            1,
            sample_start_session("sess-stalled"),
        ))
        .await
        .unwrap();
        started_rx.await.unwrap();
        let _ = ctrl.recv_control().await.unwrap().unwrap();

        // Exhaust the 512-byte upstream Control window with a padded Hello nonce
        // while the guest never drains its receive buffer.
        let filler = "x".repeat(480);
        for i in 2..6u64 {
            let _ = ctrl
                .send_control(&ControlEnvelope::new(
                    i,
                    ControlMessage::Hello {
                        protocol_version: crate::PROTOCOL_VERSION,
                        vm_epoch: 1,
                        account_key: "acct-stall".to_string(),
                        client_nonce: filler.clone(),
                    },
                ))
                .await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Disconnect client so `cleanup_client()` enters crash cancellation on
        // the credit-exhausted upstream Control writer, then invoke `hub.close()`!
        drop(ctrl);
        cli_mux.close().await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        tokio::time::timeout(Duration::from_secs(2), hub.close())
            .await
            .expect(
                "hub.close() MUST NOT deadlock behind blocked cleanup_client CancelSession write",
            );
        let _ = tokio::time::timeout(Duration::from_secs(2), serve)
            .await
            .expect("serve_client cleanup MUST complete promptly after hub.close()");
        drop(_hold_tx);
        let _ = guest_task.await;
    }

    #[tokio::test]
    async fn crash_cancellation_survives_credit_exhaustion_and_cancels_all_sessions_when_credit_restores()
     {
        // Regression test for Round 16 P1-1: exhaust upstream Control credit,
        // disconnect Client A owning TWO live sessions, wait longer than
        // SHUTDOWN_DRAIN_TIMEOUT (2.2s) while credit stays exhausted, then
        // restore guest reading without closing the hub -> BOTH original sessions
        // MUST receive CancelSession, ID reuse stays blocked until SessionExited,
        // and sibling Client B traffic continues cleanly!
        let (hub_io, guest_io) = tokio::io::duplex(4 * 1024);
        let upstream_mux = StreamMux::with_config(
            hub_io,
            MuxConfig {
                stream_window_bytes: 2048,
                close_drain_timeout: Duration::from_millis(200),
                ..MuxConfig::client()
            },
        );
        let hub = VmMuxHub::new(upstream_mux);

        let (both_started_tx, both_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (resume_read_tx, resume_read_rx) = tokio::sync::oneshot::channel::<()>();
        let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<Vec<String>>();

        let guest_task = tokio::spawn(async move {
            let gmux = StreamMux::with_config(
                guest_io,
                MuxConfig {
                    stream_window_bytes: 2048,
                    close_drain_timeout: Duration::from_millis(200),
                    ..MuxConfig::server()
                },
            );
            let ctrl = gmux.accept_stream().await.unwrap();
            for expected_sid in ["sess-multi-1", "sess-multi-2"] {
                let env = ctrl.recv_control().await.unwrap().unwrap();
                ctrl.send_control(&ControlEnvelope::new(
                    env.id,
                    ControlMessage::SessionStarted {
                        session_id: expected_sid.to_string(),
                        pid: 1001,
                    },
                ))
                .await
                .unwrap();
            }
            let _ = both_started_tx.send(());

            // Pause reading so upstream 2048-byte Control window genuinely fills
            // with valid <window Hello frames and blocks crash cancellation!
            let _ = resume_read_rx.await;

            let mut cancelled = Vec::new();
            let mut cancelled_tx = Some(cancelled_tx);
            while let Ok(Some(env)) = ctrl.recv_control().await {
                match env.payload {
                    ControlMessage::CancelSession { session_id } => {
                        cancelled.push(session_id.clone());
                        let _ = ctrl
                            .send_control(&ControlEnvelope::new(
                                1_000_000 + cancelled.len() as u64,
                                ControlMessage::SessionExited {
                                    session_id,
                                    exit_code: -15,
                                    signal: Some(15),
                                    stderr: None,
                                },
                            ))
                            .await;
                        if cancelled.len() == 2
                            && let Some(tx) = cancelled_tx.take()
                        {
                            let _ = tx.send(cancelled.clone());
                        }
                    }
                    ControlMessage::Hello { client_nonce, .. } => {
                        let _ = ctrl
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::HelloAck {
                                    vm_epoch: 7,
                                    guest_version: format!("ok:{client_nonce}"),
                                    capabilities: vec![],
                                },
                            ))
                            .await;
                    }
                    _ => {}
                }
            }
        });

        let (cli_a_io, hub_a_io) = tokio::io::duplex(64 * 1024);
        let serve_a = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_a_io).await }
        });
        let mux_a = StreamMux::new_client(cli_a_io);
        let ctrl_a = mux_a.open_stream(ChannelKind::Control).await.unwrap();

        let (cli_b_io, hub_b_io) = tokio::io::duplex(64 * 1024);
        let serve_b = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_client(hub_b_io).await }
        });
        let mux_b = StreamMux::new_client(cli_b_io);
        let ctrl_b = mux_b.open_stream(ChannelKind::Control).await.unwrap();

        for (id, sid) in [(1, "sess-multi-1"), (2, "sess-multi-2")] {
            ctrl_a
                .send_control(&ControlEnvelope::new(id, sample_start_session(sid)))
                .await
                .unwrap();
        }
        both_started_rx.await.unwrap();
        let _ = ctrl_a.recv_control().await.unwrap().unwrap();
        let _ = ctrl_a.recv_control().await.unwrap().unwrap();

        // Exhaust the 2048-byte upstream Control window with valid ~350-byte Hellos
        // (each strictly < window) while guest is paused, then wait until the hub's
        // upstream writer is genuinely blocked on credit!
        let filler = "x".repeat(280);
        for i in 10..20u64 {
            let _ = ctrl_a
                .send_control(&ControlEnvelope::new(
                    i,
                    ControlMessage::Hello {
                        protocol_version: crate::PROTOCOL_VERSION,
                        vm_epoch: 1,
                        account_key: "acct-r16".to_string(),
                        client_nonce: filler.clone(),
                    },
                ))
                .await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Disconnect Client A while owning BOTH live sessions!
        // `serve_a` MUST complete promptly (Round 17 P1-1: never hang worker thread!)
        // while background `dispatch_crash_cancellations` blocks on upstream credit!
        drop(ctrl_a);
        mux_a.close().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), serve_a)
            .await
            .expect("serve_a MUST return promptly even when crash cancellation blocks on upstream credit");

        // Confirm cancellation task is genuinely holding `upstream_control` blocked on credit!
        let wait_locked = tokio::time::Instant::now() + Duration::from_secs(2);
        while hub.upstream_control.try_lock().is_ok() && tokio::time::Instant::now() < wait_locked {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            hub.upstream_control.try_lock().is_err(),
            "crash cancellation MUST genuinely be blocked holding upstream_control while credit is exhausted"
        );

        // Even while `upstream_control` is blocked on credit, sibling Client B MUST
        // IMMEDIATELY receive fast local `E_DUPLICATE_SESSION` (Round 17 P2-1)!
        ctrl_b
            .send_control(&ControlEnvelope::new(
                50,
                sample_start_session("sess-multi-1"),
            ))
            .await
            .unwrap();
        let reuse_err = tokio::time::timeout(Duration::from_secs(1), ctrl_b.recv_control())
            .await
            .expect("fast local E_DUPLICATE_SESSION must arrive immediately while upstream credit is exhausted")
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                reuse_err.payload,
                ControlMessage::Error { ref code, .. } if code == "E_DUPLICATE_SESSION"
            ),
            "ID reuse MUST remain blocked while crash cancellation waits for credit: {reuse_err:?}"
        );

        // Restore guest reading -> BOTH crashed sessions MUST be cancelled and exited!
        let _ = resume_read_tx.send(());
        let mut cancelled = tokio::time::timeout(Duration::from_secs(3), cancelled_rx)
            .await
            .expect("both crashed sessions must receive CancelSession once credit restores")
            .unwrap();
        cancelled.sort();
        assert_eq!(cancelled, vec!["sess-multi-1", "sess-multi-2"]);

        // Sibling Client B traffic continues normally!
        ctrl_b
            .send_control(&ControlEnvelope::new(
                51,
                ControlMessage::Hello {
                    protocol_version: crate::PROTOCOL_VERSION,
                    vm_epoch: 7,
                    account_key: "acct-r16".to_string(),
                    client_nonce: "still-alive".to_string(),
                },
            ))
            .await
            .unwrap();
        let ack_b = tokio::time::timeout(Duration::from_secs(2), ctrl_b.recv_control())
            .await
            .expect("sibling HelloAck timeout")
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack_b.payload,
            ControlMessage::HelloAck { ref guest_version, .. } if guest_version == "ok:still-alive"
        ));

        mux_b.close().await;
        let _ = serve_b.await;
        hub.close().await;
        let _ = guest_task.await;
    }
}
