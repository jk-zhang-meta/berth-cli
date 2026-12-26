//! Authentic SSH/SFTP transport and pipelined multiplexed SFTP v3 client.
//!
//! The transport layer is cleanly decoupled from SSH behind `AsyncRead + AsyncWrite`
//! so the entire pipelined SFTP + cache + invalidation stack can be tested over
//! `tokio::io::duplex` or loopback TCP without requiring `/dev/fuse`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyBase64};
use russh::{ChannelMsg, Preferred, SshId, cipher, client};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tracing::{debug, trace, warn};

pub use crate::sftp_wire::*;

/// Authentic OpenSSH-style client identification string (zero product branding).
pub const SSH_CLIENT_BANNER: &str = "SSH-2.0-OpenSSH_9.9";

/// Default maximum number of concurrent in-flight SFTP requests.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 64;

/// Default bounded capacity of the unsolicited invalidation queue.
pub const DEFAULT_NOTIFY_QUEUE_CAPACITY: usize = 1024;

/// Default per-RPC timeout on SFTP requests.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default SSH channel receive window size (16 MiB for high-throughput pipelined I/O).
pub const DEFAULT_SSH_WINDOW_SIZE: u32 = 16 * 1024 * 1024;

/// Configuration for the multiplexed [`SftpClient`].
#[derive(Debug, Clone)]
pub struct SftpClientConfig {
    pub max_in_flight: usize,
    pub io_chunk_bytes: usize,
    pub notify_queue_capacity: usize,
    pub request_timeout: Duration,
}

impl Default for SftpClientConfig {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            io_chunk_bytes: MAX_IO_CHUNK_BYTES,
            notify_queue_capacity: DEFAULT_NOTIFY_QUEUE_CAPACITY,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Configuration for an authentic SSH connection to `host:port`.
#[derive(Debug, Clone)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub client_private_key: PrivateKey,
    pub pinned_host_pubkey: PublicKey,
    pub connect_timeout: Duration,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    pub sftp: SftpClientConfig,
}

/// Parses an OpenSSH public key line (e.g. `"ssh-ed25519 AAAA... comment"`) or base64 key blob.
pub fn parse_openssh_pubkey(text: &str) -> Result<PublicKey, SftpError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(SftpError::Ssh("empty host public key".into()));
    }
    if let Ok(pk) = PublicKey::from_openssh(trimmed) {
        return Ok(pk);
    }
    let mut parts = trimmed.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(_algo), Some(b64)) => russh::keys::parse_public_key_base64(b64)
            .map_err(|e| SftpError::Ssh(format!("failed to parse host public key: {e}"))),
        (Some(b64), None) => russh::keys::parse_public_key_base64(b64)
            .map_err(|e| SftpError::Ssh(format!("failed to parse host public key: {e}"))),
        _ => Err(SftpError::Ssh("malformed host public key".into())),
    }
}

/// Loads an OpenSSH public key from either an inline key string or a file path.
pub fn load_openssh_pubkey(spec: &str) -> Result<PublicKey, SftpError> {
    let trimmed = spec.trim();
    if trimmed.starts_with("ssh-") || trimmed.starts_with("ecdsa-") || trimmed.starts_with("sk-") {
        return parse_openssh_pubkey(trimmed);
    }
    let path = Path::new(trimmed);
    if path.exists() {
        let contents = std::fs::read_to_string(path)?;
        return parse_openssh_pubkey(&contents);
    }
    parse_openssh_pubkey(trimmed)
}

/// Loads an unencrypted OpenSSH / PKCS#8 private key from a file path.
pub fn load_private_key(path: impl AsRef<Path>) -> Result<PrivateKey, SftpError> {
    russh::keys::load_secret_key(path, None)
        .map_err(|e| SftpError::Ssh(format!("failed to load identity key: {e}")))
}

/// Builds the `russh::client::Config` preferring `aes128-gcm@openssh.com` and `ssh-ed25519`.
#[must_use]
pub fn build_ssh_client_config(cfg: &SshConnectConfig) -> client::Config {
    let mut preferred = Preferred::DEFAULT;
    preferred.cipher = Cow::Borrowed(&[
        cipher::AES_128_GCM,
        cipher::AES_256_GCM,
        cipher::CHACHA20_POLY1305,
        cipher::AES_128_CTR,
        cipher::AES_256_CTR,
    ]);
    preferred.key = Cow::Borrowed(&[russh::keys::Algorithm::Ed25519]);

    client::Config {
        client_id: SshId::Standard(Cow::Borrowed(SSH_CLIENT_BANNER)),
        window_size: DEFAULT_SSH_WINDOW_SIZE,
        maximum_packet_size: 32768,
        channel_buffer_size: 256,
        preferred,
        keepalive_interval: cfg.keepalive_interval,
        keepalive_max: cfg.keepalive_max,
        nodelay: true,
        ..client::Config::default()
    }
}

/// Constant-time comparison of two byte slices to prevent timing leaks during host key pinning.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Strict `russh::client::Handler` enforcing pinned Ed25519 server host public key verification.
pub struct PinnedHostKeyHandler {
    expected_pubkey_bytes: Vec<u8>,
    expected_algorithm: russh::keys::Algorithm,
    verified: Arc<AtomicBool>,
    mismatch_reason: Arc<std::sync::Mutex<Option<String>>>,
}

impl PinnedHostKeyHandler {
    #[must_use]
    pub fn new(pinned: &PublicKey) -> Self {
        Self {
            expected_pubkey_bytes: pinned.public_key_bytes(),
            expected_algorithm: pinned.algorithm(),
            verified: Arc::new(AtomicBool::new(false)),
            mismatch_reason: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[must_use]
    pub fn verified_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.verified)
    }

    #[must_use]
    pub fn mismatch_slot(&self) -> Arc<std::sync::Mutex<Option<String>>> {
        Arc::clone(&self.mismatch_reason)
    }
}

impl client::Handler for PinnedHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        if server_public_key.algorithm() != self.expected_algorithm {
            let msg = format!(
                "algorithm mismatch: expected {}, got {}",
                self.expected_algorithm,
                server_public_key.algorithm()
            );
            if let Ok(mut slot) = self.mismatch_reason.lock() {
                *slot = Some(msg);
            }
            return Ok(false);
        }

        let got = server_public_key.public_key_bytes();
        if ct_eq(&got, &self.expected_pubkey_bytes) {
            self.verified.store(true, Ordering::Release);
            Ok(true)
        } else {
            if let Ok(mut slot) = self.mismatch_reason.lock() {
                *slot = Some("server Ed25519 host key does not match pinned key".into());
            }
            Ok(false)
        }
    }
}

/// Active SSH + SFTP connection owning the SSH session handle alongside the multiplexed SFTP client.
pub struct SshSftpSession {
    handle: client::Handle<PinnedHostKeyHandler>,
    pub client: SftpClient,
}

impl SshSftpSession {
    /// Gracefully disconnects the underlying SSH session and closes the SFTP channel.
    pub async fn disconnect(self) {
        self.client.close_transport();
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "unmount", "en")
            .await;
    }
}

/// Connects over real TCP + SSH to `cfg.host:cfg.port`, authenticates with the client Ed25519 key,
/// strictly verifies the pinned server Ed25519 host key, opens the `"sftp"` subsystem, and returns
/// a live [`SshSftpSession`] plus its unsolicited [`NotifyReceiver`].
pub async fn connect_ssh_sftp(
    cfg: &SshConnectConfig,
) -> Result<(SshSftpSession, NotifyReceiver), SftpError> {
    let addr = format!("{}:{}", cfg.host, cfg.port);
    let tcp = tokio::time::timeout(cfg.connect_timeout, tokio::net::TcpStream::connect(&addr))
        .await
        .map_err(|_| SftpError::Timeout)??;
    let _ = tcp.set_nodelay(true);
    connect_ssh_sftp_over_stream(cfg, tcp).await
}

/// Same as [`connect_ssh_sftp`] over any `AsyncRead + AsyncWrite` stream (used for testing real
/// SSH handshakes over `tokio::io::duplex` or loopback TCP).
pub async fn connect_ssh_sftp_over_stream<S>(
    cfg: &SshConnectConfig,
    stream: S,
) -> Result<(SshSftpSession, NotifyReceiver), SftpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ssh_config = Arc::new(build_ssh_client_config(cfg));
    let handler = PinnedHostKeyHandler::new(&cfg.pinned_host_pubkey);
    let verified = handler.verified_flag();
    let mismatch = handler.mismatch_slot();

    let mut handle = tokio::time::timeout(
        cfg.connect_timeout,
        client::connect_stream(ssh_config, stream, handler),
    )
    .await
    .map_err(|_| SftpError::Timeout)?
    .map_err(|e| {
        if let Ok(slot) = mismatch.lock()
            && let Some(reason) = slot.as_ref()
        {
            return SftpError::HostKeyMismatch(reason.clone());
        }
        SftpError::Ssh(e.to_string())
    })?;

    if !verified.load(Ordering::Acquire) {
        let reason = mismatch
            .lock()
            .ok()
            .and_then(|s| s.clone())
            .unwrap_or_else(|| "host key was not verified".into());
        return Err(SftpError::HostKeyMismatch(reason));
    }

    let auth_key = PrivateKeyWithHashAlg::new(Arc::new(cfg.client_private_key.clone()), None);
    let auth_res = tokio::time::timeout(
        cfg.connect_timeout,
        handle.authenticate_publickey(&cfg.username, auth_key),
    )
    .await
    .map_err(|_| SftpError::Timeout)?
    .map_err(|e| SftpError::Ssh(format!("publickey auth error: {e}")))?;

    if !auth_res.success() {
        return Err(SftpError::AuthFailed);
    }

    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| SftpError::Ssh(format!("channel_open_session failed: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| SftpError::Ssh(format!("request_subsystem(sftp) failed: {e}")))?;

    // Wait for explicit subsystem confirmation before converting to a byte stream.
    loop {
        match tokio::time::timeout(cfg.connect_timeout, channel.wait())
            .await
            .map_err(|_| SftpError::Timeout)?
        {
            Some(ChannelMsg::Success) => break,
            Some(ChannelMsg::Failure) => {
                return Err(SftpError::Ssh("server rejected 'sftp' subsystem".into()));
            }
            Some(ChannelMsg::WindowAdjusted { .. }) => continue,
            Some(ChannelMsg::Close | ChannelMsg::Eof) | None => {
                return Err(SftpError::Ssh(
                    "SSH channel closed while starting 'sftp' subsystem".into(),
                ));
            }
            Some(other) => {
                debug!(?other, "ignoring unexpected channel msg before sftp start");
            }
        }
    }

    let channel_stream = channel.into_stream();
    let (sftp_client, notify_rx) =
        SftpClient::connect_stream(channel_stream, cfg.sftp.clone()).await?;
    Ok((
        SshSftpSession {
            handle,
            client: sftp_client,
        },
        notify_rx,
    ))
}

/// Overflow slot used if the bounded notification `mpsc` ever fills under burst load.
/// Prevents the SFTP reader task from ever blocking on the notification worker.
#[derive(Debug, Default)]
struct OverflowState {
    pending: Option<InvalNotification>,
    closed: bool,
}

/// Bounded receiver for unsolicited `notify-inval@openssh.ext` server-push events.
pub struct NotifyReceiver {
    rx: mpsc::Receiver<InvalNotification>,
    overflow: Arc<std::sync::Mutex<OverflowState>>,
    overflow_wake: Arc<Notify>,
}

impl NotifyReceiver {
    /// Creates a standalone channel pair for unit testing [`crate::notify_worker::NotifyWorker`].
    #[must_use]
    pub fn channel(capacity: usize) -> (NotifySender, Self) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let overflow = Arc::new(std::sync::Mutex::new(OverflowState::default()));
        let overflow_wake = Arc::new(Notify::new());
        (
            NotifySender {
                tx,
                overflow: Arc::clone(&overflow),
                overflow_wake: Arc::clone(&overflow_wake),
            },
            Self {
                rx,
                overflow,
                overflow_wake,
            },
        )
    }

    /// Receives the next invalidation event, draining bounded `mpsc` first and
    /// surfacing any coalesced root overflow event without losing the highest `seq`.
    pub async fn recv(&mut self) -> Option<InvalNotification> {
        loop {
            if let Ok(ev) = self.rx.try_recv() {
                return Some(ev);
            }
            if let Some(ev) = self.take_overflow() {
                return Some(ev);
            }
            if self.is_overflow_closed() {
                return self.rx.recv().await;
            }
            tokio::select! {
                biased;
                maybe = self.rx.recv() => {
                    if let Some(ev) = maybe {
                        return Some(ev);
                    }
                    if let Some(ev) = self.take_overflow() {
                        return Some(ev);
                    }
                    return None;
                }
                () = self.overflow_wake.notified() => {
                    if let Some(ev) = self.take_overflow() {
                        return Some(ev);
                    }
                }
            }
        }
    }

    fn take_overflow(&self) -> Option<InvalNotification> {
        self.overflow.lock().ok().and_then(|mut g| g.pending.take())
    }

    fn is_overflow_closed(&self) -> bool {
        self.overflow.lock().map(|g| g.closed).unwrap_or(true)
    }
}

/// Non-blocking sender paired with [`NotifyReceiver`].
#[derive(Clone)]
pub struct NotifySender {
    tx: mpsc::Sender<InvalNotification>,
    overflow: Arc<std::sync::Mutex<OverflowState>>,
    overflow_wake: Arc<Notify>,
}

impl NotifySender {
    /// Non-blocking push: delivers onto the bounded `mpsc` channel, or coalesces
    /// into a root `SubtreeOverflow` preserving the maximum `seq` if full.
    pub fn push_nonblocking(&self, event: InvalNotification) {
        match self.tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(ev)) => {
                warn!(
                    seq = ev.seq,
                    path = %ev.path,
                    "notify-inval queue full; coalescing into root subtree_overflow"
                );
                if let Ok(mut g) = self.overflow.lock() {
                    let seq = g.pending.as_ref().map_or(ev.seq, |cur| cur.seq.max(ev.seq));
                    g.pending = Some(InvalNotification {
                        seq,
                        kind: InvalKind::SubtreeOverflow,
                        path: "/".to_owned(),
                        parent: None,
                        name: None,
                    });
                }
                self.overflow_wake.notify_one();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// Marks the sender closed so [`NotifyReceiver::recv`] terminates cleanly once drained.
    pub fn close(&self) {
        if let Ok(mut g) = self.overflow.lock() {
            g.closed = true;
        }
        self.overflow_wake.notify_waiters();
    }
}

type PendingMap = HashMap<u32, oneshot::Sender<Result<SftpPacket, SftpError>>>;

struct SftpClientInner {
    next_id: AtomicU32,
    in_flight_sem: Arc<Semaphore>,
    pending: Arc<std::sync::Mutex<PendingMap>>,
    outbound_tx: mpsc::Sender<Bytes>,
    server_version: u32,
    server_extensions: HashMap<String, String>,
    io_chunk_bytes: usize,
    request_timeout: Duration,
    closed: Arc<AtomicBool>,
    reader_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    writer_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for SftpClientInner {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut h) = self.reader_task.lock()
            && let Some(task) = h.take()
        {
            task.abort();
        }
        if let Ok(mut h) = self.writer_task.lock()
            && let Some(task) = h.take()
        {
            task.abort();
        }
    }
}

/// Async, pipelined, multiplexed SFTP v3 + vendor-extensions client.
#[derive(Clone)]
pub struct SftpClient {
    inner: Arc<SftpClientInner>,
}

/// Trait abstracting `barrier-ack@openssh.ext` sending so `NotifyWorker` can be unit-tested
/// cleanly with either a real [`SftpClient`] or a mock recorder.
pub trait BarrierAckSender: Send + Sync + 'static {
    fn send_barrier_ack(
        &self,
        seq: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), SftpError>> + Send + '_>>;
}

impl BarrierAckSender for SftpClient {
    fn send_barrier_ack(
        &self,
        seq: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), SftpError>> + Send + '_>> {
        Box::pin(async move { self.barrier_ack(seq).await })
    }
}

impl SftpClient {
    /// Runs the SFTP v3 `INIT`/`VERSION` handshake over any `AsyncRead + AsyncWrite` stream
    /// and starts the pipelined background reader/writer multiplexer tasks.
    pub async fn connect_stream<S>(
        mut stream: S,
        config: SftpClientConfig,
    ) -> Result<(Self, NotifyReceiver), SftpError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let init_pkt = SftpPacket::Init {
            version: SFTP_VERSION_3,
            extensions: Vec::new(),
        };
        let framed = init_pkt.encode_framed()?;
        tokio::time::timeout(config.request_timeout, async {
            stream.write_all(&framed).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| SftpError::Timeout)??;

        let version_pkt =
            tokio::time::timeout(config.request_timeout, read_framed_packet(&mut stream))
                .await
                .map_err(|_| SftpError::Timeout)??;

        let (server_version, server_extensions) = match version_pkt {
            SftpPacket::Version {
                version,
                extensions,
            } => (version, extensions),
            other => {
                return Err(SftpError::Protocol(format!(
                    "expected SSH_FXP_VERSION, got {other:?}"
                )));
            }
        };

        let (read_half, write_half) = tokio::io::split(stream);
        let max_in_flight = config.max_in_flight.max(1);
        let io_chunk_bytes = config.io_chunk_bytes.clamp(4096, MAX_IO_CHUNK_BYTES);
        let (outbound_tx, outbound_rx) = mpsc::channel::<Bytes>(max_in_flight.saturating_mul(2));
        let (notify_tx, notify_rx) = NotifyReceiver::channel(config.notify_queue_capacity);

        let pending: Arc<std::sync::Mutex<PendingMap>> =
            Arc::new(std::sync::Mutex::new(HashMap::with_capacity(max_in_flight)));
        let closed = Arc::new(AtomicBool::new(false));

        let writer_closed = Arc::clone(&closed);
        let writer_pending = Arc::clone(&pending);
        let writer_task = tokio::spawn(async move {
            run_writer_loop(write_half, outbound_rx, writer_closed, writer_pending).await;
        });

        let reader_closed = Arc::clone(&closed);
        let reader_pending = Arc::clone(&pending);
        let reader_task = tokio::spawn(async move {
            run_reader_loop(read_half, reader_pending, notify_tx, reader_closed).await;
        });

        let client = Self {
            inner: Arc::new(SftpClientInner {
                next_id: AtomicU32::new(1),
                in_flight_sem: Arc::new(Semaphore::new(max_in_flight)),
                pending,
                outbound_tx,
                server_version,
                server_extensions,
                io_chunk_bytes,
                request_timeout: config.request_timeout,
                closed,
                reader_task: std::sync::Mutex::new(Some(reader_task)),
                writer_task: std::sync::Mutex::new(Some(writer_task)),
            }),
        };

        Ok((client, notify_rx))
    }

    /// Negotiated server SFTP version.
    #[must_use]
    pub fn server_version(&self) -> u32 {
        self.inner.server_version
    }

    /// Extensions advertised by the server in `SSH_FXP_VERSION`.
    #[must_use]
    pub fn server_extensions(&self) -> &HashMap<String, String> {
        &self.inner.server_extensions
    }

    #[must_use]
    pub fn supports_extension(&self, name: &str) -> bool {
        self.inner.server_extensions.contains_key(name)
    }

    #[must_use]
    pub fn io_chunk_bytes(&self) -> usize {
        self.inner.io_chunk_bytes
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Closes background transport loops and wakes any pending RPC waiters.
    pub fn close_transport(&self) {
        self.inner.closed.store(true, Ordering::Release);
        fail_all_pending(&self.inner.pending);
        if let Ok(mut h) = self.inner.reader_task.lock()
            && let Some(task) = h.take()
        {
            task.abort();
        }
        if let Ok(mut h) = self.inner.writer_task.lock()
            && let Some(task) = h.take()
        {
            task.abort();
        }
    }

    /// Allocates a non-zero request ID (`0` is reserved for unsolicited server pushes).
    fn alloc_id(&self) -> u32 {
        loop {
            let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Sends a single SFTP request packet under the bounded in-flight semaphore and awaits its reply.
    async fn roundtrip(
        &self,
        make_packet: impl FnOnce(u32) -> SftpPacket,
    ) -> Result<SftpPacket, SftpError> {
        self.roundtrip_inner(make_packet, false).await
    }

    /// Sends an urgent cache-coherence control packet (e.g. `barrier-ack@openssh.ext`)
    /// bypassing the ordinary data in-flight semaphore so 64 slow file I/O requests
    /// can never head-of-line block barrier acknowledgments.
    async fn roundtrip_control(
        &self,
        make_packet: impl FnOnce(u32) -> SftpPacket,
    ) -> Result<SftpPacket, SftpError> {
        self.roundtrip_inner(make_packet, true).await
    }

    async fn roundtrip_inner(
        &self,
        make_packet: impl FnOnce(u32) -> SftpPacket,
        bypass_data_limit: bool,
    ) -> Result<SftpPacket, SftpError> {
        if self.is_closed() {
            return Err(SftpError::TransportClosed);
        }

        let _permit = if bypass_data_limit {
            None
        } else {
            Some(
                self.inner
                    .in_flight_sem
                    .acquire()
                    .await
                    .map_err(|_| SftpError::TransportClosed)?,
            )
        };

        let id = self.alloc_id();
        let pkt = make_packet(id);
        let framed = pkt.encode_framed()?;

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .inner
                .pending
                .lock()
                .map_err(|_| SftpError::TransportClosed)?;
            if self.is_closed() {
                return Err(SftpError::TransportClosed);
            }
            guard.insert(id, tx);
        }

        if self.inner.outbound_tx.send(framed).await.is_err() {
            if let Ok(mut guard) = self.inner.pending.lock() {
                guard.remove(&id);
            }
            return Err(SftpError::TransportClosed);
        }

        match tokio::time::timeout(self.inner.request_timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(SftpError::TransportClosed),
            Err(_) => {
                if let Ok(mut guard) = self.inner.pending.lock() {
                    guard.remove(&id);
                }
                Err(SftpError::Timeout)
            }
        }
    }

    fn expect_status_ok(pkt: SftpPacket) -> Result<(), SftpError> {
        match pkt {
            SftpPacket::Status {
                code: SftpStatusCode::Ok,
                ..
            } => Ok(()),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_STATUS, got {other:?}"
            ))),
        }
    }

    // ---- Standard SFTP v3 operations ----

    pub async fn open(
        &self,
        filename: &str,
        pflags: u32,
        attrs: SftpAttrs,
    ) -> Result<SftpHandle, SftpError> {
        let filename = filename.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Open {
                id,
                filename,
                pflags,
                attrs,
            })
            .await?;
        match reply {
            SftpPacket::Handle { handle, .. } => Ok(handle),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_HANDLE, got {other:?}"
            ))),
        }
    }

    pub async fn close(&self, handle: &SftpHandle) -> Result<(), SftpError> {
        let handle = handle.clone();
        let reply = self
            .roundtrip(move |id| SftpPacket::Close { id, handle })
            .await?;
        Self::expect_status_ok(reply)
    }

    /// Reads a single chunk (`<= MAX_IO_CHUNK_BYTES`). Returns an empty `Bytes` on EOF.
    pub async fn read(
        &self,
        handle: &SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Bytes, SftpError> {
        let handle = handle.clone();
        let reply = self
            .roundtrip(move |id| SftpPacket::Read {
                id,
                handle,
                offset,
                len,
            })
            .await?;
        match reply {
            SftpPacket::Data { data, .. } => Ok(data),
            SftpPacket::Status {
                code: SftpStatusCode::Eof,
                ..
            } => Ok(Bytes::new()),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_DATA, got {other:?}"
            ))),
        }
    }

    /// Pipelines concurrent 1 MiB `SSH_FXP_READ` requests across `[offset, offset + len)`
    /// while preserving exact offset ordering and truncating cleanly at EOF.
    pub async fn read_range_pipelined(
        &self,
        handle: &SftpHandle,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, SftpError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let chunk_size = self.inner.io_chunk_bytes;
        if len <= chunk_size {
            let chunk = self.read(handle, offset, len as u32).await?;
            return Ok(chunk.to_vec());
        }

        let num_chunks = len.div_ceil(chunk_size);
        let mut tasks = Vec::with_capacity(num_chunks);
        for idx in 0..num_chunks {
            let chunk_off = offset
                .checked_add((idx * chunk_size) as u64)
                .ok_or_else(|| SftpError::Io(io::Error::from_raw_os_error(libc::EFBIG)))?;
            let remaining = len - idx * chunk_size;
            let req_len = remaining.min(chunk_size) as u32;
            let client = self.clone();
            let handle = handle.clone();
            tasks.push(tokio::spawn(async move {
                let data = client.read(&handle, chunk_off, req_len).await?;
                Ok::<(usize, u32, Bytes), SftpError>((idx, req_len, data))
            }));
        }

        let mut results: Vec<Option<(u32, Bytes)>> = vec![None; num_chunks];
        for task in tasks {
            let (idx, req_len, data) = task
                .await
                .map_err(|e| SftpError::Protocol(format!("pipelined read task failed: {e}")))??;
            results[idx] = Some((req_len, data));
        }

        let mut out = Vec::with_capacity(len);
        for slot in results {
            let Some((req_len, data)) = slot else {
                break;
            };
            let got = data.len();
            out.extend_from_slice(&data);
            if got < req_len as usize {
                // Reached EOF or short read: stop at the first short chunk.
                break;
            }
        }
        Ok(out)
    }

    /// Sends a single `SSH_FXP_WRITE` chunk (`1..=io_chunk_bytes`) and awaits `SSH_FX_OK`.
    async fn write_chunk(
        &self,
        handle: &SftpHandle,
        offset: u64,
        data: Bytes,
    ) -> Result<usize, SftpError> {
        let len = data.len();
        if len == 0 {
            return Ok(0);
        }
        if len > self.inner.io_chunk_bytes {
            return Err(SftpError::Protocol(format!(
                "write chunk length {len} exceeds io_chunk_bytes {}",
                self.inner.io_chunk_bytes
            )));
        }
        offset
            .checked_add(len as u64)
            .ok_or_else(|| SftpError::Io(io::Error::from_raw_os_error(libc::EFBIG)))?;
        let handle = handle.clone();
        let reply = self
            .roundtrip(move |id| SftpPacket::Write {
                id,
                handle,
                offset,
                data,
            })
            .await?;
        Self::expect_status_ok(reply)?;
        Ok(len)
    }

    /// Writes `data` starting at `offset`, looping in chunks of at most `io_chunk_bytes`,
    /// advancing the file offset accurately on every acknowledged chunk, and failing closed
    /// on any offset overflow, short/zero acknowledgment, or remote error.
    pub async fn write(
        &self,
        handle: &SftpHandle,
        offset: u64,
        data: Bytes,
    ) -> Result<usize, SftpError> {
        let total = data.len();
        if total == 0 {
            return Ok(0);
        }
        offset
            .checked_add(total as u64)
            .ok_or_else(|| SftpError::Io(io::Error::from_raw_os_error(libc::EFBIG)))?;

        let chunk_size = self.inner.io_chunk_bytes;
        let mut written = 0usize;
        while written < total {
            let chunk_off = offset
                .checked_add(written as u64)
                .ok_or_else(|| SftpError::Io(io::Error::from_raw_os_error(libc::EFBIG)))?;
            let end = (written + chunk_size).min(total);
            let slice = data.slice(written..end);
            let expected = slice.len();
            let acked = self.write_chunk(handle, chunk_off, slice).await?;
            if acked == 0 || acked > expected {
                return Err(SftpError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!(
                        "invalid SFTP write acknowledgment: expected {expected} bytes, got {acked}"
                    ),
                )));
            }
            written += acked;
        }
        Ok(written)
    }

    /// Pipelines concurrent `io_chunk_bytes` `SSH_FXP_WRITE` requests and awaits remote
    /// `SSH_FX_OK` for EVERY chunk before returning (strict write-through semantics).
    ///
    /// Fails closed on offset overflow, short/mismatched chunk acknowledgment, task failure,
    /// or any remote error — never silently reporting full bytes written.
    pub async fn write_all_pipelined(
        &self,
        handle: &SftpHandle,
        offset: u64,
        data: Bytes,
    ) -> Result<usize, SftpError> {
        let total = data.len();
        if total == 0 {
            return Ok(0);
        }
        offset
            .checked_add(total as u64)
            .ok_or_else(|| SftpError::Io(io::Error::from_raw_os_error(libc::EFBIG)))?;

        let chunk_size = self.inner.io_chunk_bytes;
        if total <= chunk_size {
            let written = self.write(handle, offset, data).await?;
            if written != total {
                return Err(SftpError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short SFTP write: expected {total} bytes, wrote {written}"),
                )));
            }
            return Ok(written);
        }

        let num_chunks = total.div_ceil(chunk_size);
        let mut tasks = Vec::with_capacity(num_chunks);
        for idx in 0..num_chunks {
            let start = idx * chunk_size;
            let end = (start + chunk_size).min(total);
            let expected = end - start;
            let slice = data.slice(start..end);
            let chunk_off = offset
                .checked_add(start as u64)
                .ok_or_else(|| SftpError::Io(io::Error::from_raw_os_error(libc::EFBIG)))?;
            let client = self.clone();
            let handle = handle.clone();
            tasks.push(tokio::spawn(async move {
                let written = client.write(&handle, chunk_off, slice).await?;
                Ok::<(usize, usize), SftpError>((expected, written))
            }));
        }

        let mut total_written = 0usize;
        let mut first_err: Option<SftpError> = None;
        for task in tasks {
            match task.await {
                Ok(Ok((expected, written))) => {
                    if written != expected {
                        if first_err.is_none() {
                            first_err = Some(SftpError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                format!(
                                    "short SFTP write chunk: expected {expected} bytes, wrote {written}"
                                ),
                            )));
                        }
                    } else {
                        total_written += written;
                    }
                }
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err =
                            Some(SftpError::Protocol(format!("pipelined write panic: {e}")));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        if total_written != total {
            return Err(SftpError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                format!(
                    "short pipelined SFTP write: expected {total} bytes, wrote {total_written}"
                ),
            )));
        }
        Ok(total_written)
    }

    pub async fn lstat(&self, path: &str) -> Result<SftpAttrs, SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Lstat { id, path })
            .await?;
        match reply {
            SftpPacket::Attrs { attrs, .. } => Ok(attrs),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_ATTRS, got {other:?}"
            ))),
        }
    }

    pub async fn stat(&self, path: &str) -> Result<SftpAttrs, SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Stat { id, path })
            .await?;
        match reply {
            SftpPacket::Attrs { attrs, .. } => Ok(attrs),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_ATTRS, got {other:?}"
            ))),
        }
    }

    pub async fn fstat(&self, handle: &SftpHandle) -> Result<SftpAttrs, SftpError> {
        let handle = handle.clone();
        let reply = self
            .roundtrip(move |id| SftpPacket::Fstat { id, handle })
            .await?;
        match reply {
            SftpPacket::Attrs { attrs, .. } => Ok(attrs),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_ATTRS, got {other:?}"
            ))),
        }
    }

    pub async fn setstat(&self, path: &str, attrs: SftpAttrs) -> Result<(), SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Setstat { id, path, attrs })
            .await?;
        Self::expect_status_ok(reply)
    }

    pub async fn fsetstat(&self, handle: &SftpHandle, attrs: SftpAttrs) -> Result<(), SftpError> {
        let handle = handle.clone();
        let reply = self
            .roundtrip(move |id| SftpPacket::Fsetstat { id, handle, attrs })
            .await?;
        Self::expect_status_ok(reply)
    }

    pub async fn opendir(&self, path: &str) -> Result<SftpHandle, SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Opendir { id, path })
            .await?;
        match reply {
            SftpPacket::Handle { handle, .. } => Ok(handle),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_HANDLE, got {other:?}"
            ))),
        }
    }

    /// Reads one batch of directory entries; returns `Ok(None)` on `SSH_FX_EOF`.
    pub async fn readdir(
        &self,
        handle: &SftpHandle,
    ) -> Result<Option<Vec<SftpNameEntry>>, SftpError> {
        let handle = handle.clone();
        let reply = self
            .roundtrip(move |id| SftpPacket::Readdir { id, handle })
            .await?;
        match reply {
            SftpPacket::Name { entries, .. } => Ok(Some(entries)),
            SftpPacket::Status {
                code: SftpStatusCode::Eof,
                ..
            } => Ok(None),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_NAME, got {other:?}"
            ))),
        }
    }

    pub async fn remove(&self, filename: &str) -> Result<(), SftpError> {
        let filename = filename.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Remove { id, filename })
            .await?;
        Self::expect_status_ok(reply)
    }

    pub async fn mkdir(&self, path: &str, attrs: SftpAttrs) -> Result<(), SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Mkdir { id, path, attrs })
            .await?;
        Self::expect_status_ok(reply)
    }

    pub async fn rmdir(&self, path: &str) -> Result<(), SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Rmdir { id, path })
            .await?;
        Self::expect_status_ok(reply)
    }

    pub async fn realpath(&self, path: &str) -> Result<String, SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Realpath { id, path })
            .await?;
        match reply {
            SftpPacket::Name { mut entries, .. } => entries
                .drain(..)
                .next()
                .map(|e| e.filename)
                .ok_or_else(|| SftpError::Protocol("empty REALPATH reply".into())),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_NAME, got {other:?}"
            ))),
        }
    }

    pub async fn rename(&self, oldpath: &str, newpath: &str) -> Result<(), SftpError> {
        let oldpath = oldpath.to_owned();
        let newpath = newpath.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Rename {
                id,
                oldpath,
                newpath,
            })
            .await?;
        Self::expect_status_ok(reply)
    }

    pub async fn readlink(&self, path: &str) -> Result<String, SftpError> {
        let path = path.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Readlink { id, path })
            .await?;
        match reply {
            SftpPacket::Name { mut entries, .. } => entries
                .drain(..)
                .next()
                .map(|e| e.filename)
                .ok_or_else(|| SftpError::Protocol("empty READLINK reply".into())),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_NAME, got {other:?}"
            ))),
        }
    }

    pub async fn symlink(&self, linkpath: &str, targetpath: &str) -> Result<(), SftpError> {
        let linkpath = linkpath.to_owned();
        let targetpath = targetpath.to_owned();
        let reply = self
            .roundtrip(move |id| SftpPacket::Symlink {
                id,
                linkpath,
                targetpath,
            })
            .await?;
        Self::expect_status_ok(reply)
    }

    // ---- Vendor SFTP Extensions (SSH_FXP_EXTENDED = 200) ----

    /// Atomic rename-over using `posix-rename@openssh.com` (falling back to standard `RENAME`
    /// only if the server did not advertise the extension).
    pub async fn posix_rename(&self, oldpath: &str, newpath: &str) -> Result<(), SftpError> {
        if !self.supports_extension(EXT_POSIX_RENAME) {
            return self.rename(oldpath, newpath).await;
        }
        let payload = encode_two_paths_payload(oldpath, newpath);
        let reply = self
            .roundtrip(move |id| SftpPacket::Extended {
                id,
                request: EXT_POSIX_RENAME.to_owned(),
                data: payload,
            })
            .await?;
        Self::expect_status_ok(reply)
    }

    /// Atomic hardlink creation using `hardlink@openssh.com`.
    pub async fn hardlink(&self, oldpath: &str, newpath: &str) -> Result<(), SftpError> {
        let payload = encode_two_paths_payload(oldpath, newpath);
        let reply = self
            .roundtrip(move |id| SftpPacket::Extended {
                id,
                request: EXT_HARDLINK.to_owned(),
                data: payload,
            })
            .await?;
        Self::expect_status_ok(reply)
    }

    /// Remote handle flush using `fsync@openssh.com`.
    pub async fn fsync(&self, handle: &SftpHandle) -> Result<(), SftpError> {
        let payload = encode_handle_payload(handle);
        let reply = self
            .roundtrip(move |id| SftpPacket::Extended {
                id,
                request: EXT_FSYNC.to_owned(),
                data: payload,
            })
            .await?;
        Self::expect_status_ok(reply)
    }

    /// Filesystem statistics using `statvfs@openssh.com`.
    pub async fn statvfs(&self, path: &str) -> Result<StatvfsInfo, SftpError> {
        let payload = encode_single_string_payload(path);
        let reply = self
            .roundtrip(move |id| SftpPacket::Extended {
                id,
                request: EXT_STATVFS.to_owned(),
                data: payload,
            })
            .await?;
        match reply {
            SftpPacket::ExtendedReply { data, .. } => decode_statvfs_reply(&data),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_EXTENDED_REPLY for statvfs, got {other:?}"
            ))),
        }
    }

    /// Queries server transfer limits via `limits@openssh.com`.
    pub async fn limits(&self) -> Result<LimitsInfo, SftpError> {
        let reply = self
            .roundtrip(|id| SftpPacket::Extended {
                id,
                request: EXT_LIMITS.to_owned(),
                data: Bytes::new(),
            })
            .await?;
        match reply {
            SftpPacket::ExtendedReply { data, .. } => decode_limits_reply(&data),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "expected SSH_FXP_EXTENDED_REPLY for limits, got {other:?}"
            ))),
        }
    }

    /// Batched directory listing via `readdirplus@openssh.ext` (one roundtrip), with automatic
    /// fallback to standard `OPENDIR` + `READDIR` loop + `CLOSE` when unsupported.
    pub async fn readdirplus(&self, path: &str) -> Result<Vec<ReaddirPlusEntry>, SftpError> {
        if self.supports_extension(EXT_READDIRPLUS) {
            let payload = encode_single_string_payload(path);
            let reply = self
                .roundtrip(move |id| SftpPacket::Extended {
                    id,
                    request: EXT_READDIRPLUS.to_owned(),
                    data: payload,
                })
                .await?;
            match reply {
                SftpPacket::ExtendedReply { data, .. } => {
                    return decode_readdirplus_reply(&data);
                }
                SftpPacket::Name { entries, .. } => {
                    return Ok(entries
                        .into_iter()
                        .map(|e| ReaddirPlusEntry {
                            filename: e.filename,
                            attrs: e.attrs,
                        })
                        .collect());
                }
                SftpPacket::Status {
                    code: SftpStatusCode::OpUnsupported,
                    ..
                } => {
                    // Fall through to standard OPENDIR/READDIR/CLOSE.
                }
                SftpPacket::Status { code, message, .. } => {
                    return Err(SftpError::Status { code, message });
                }
                other => {
                    return Err(SftpError::Protocol(format!(
                        "unexpected readdirplus reply: {other:?}"
                    )));
                }
            }
        }

        self.readdir_standard_all(path).await
    }

    async fn readdir_standard_all(&self, path: &str) -> Result<Vec<ReaddirPlusEntry>, SftpError> {
        let handle = self.opendir(path).await?;
        let mut all = Vec::new();
        let read_res = loop {
            match self.readdir(&handle).await {
                Ok(Some(batch)) => {
                    for entry in batch {
                        all.push(ReaddirPlusEntry {
                            filename: entry.filename,
                            attrs: entry.attrs,
                        });
                    }
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        let _ = self.close(&handle).await;
        read_res?;
        Ok(all)
    }

    /// Sends `barrier-ack@openssh.ext` acknowledging processed invalidation sequence `seq`.
    pub async fn barrier_ack(&self, seq: u64) -> Result<(), SftpError> {
        let payload = encode_barrier_ack_payload(seq);
        let reply = self
            .roundtrip_control(move |id| SftpPacket::Extended {
                id,
                request: EXT_BARRIER_ACK.to_owned(),
                data: payload,
            })
            .await?;
        match reply {
            SftpPacket::Status {
                code: SftpStatusCode::Ok,
                ..
            }
            | SftpPacket::ExtendedReply { .. } => Ok(()),
            SftpPacket::Status { code, message, .. } => Err(SftpError::Status { code, message }),
            other => Err(SftpError::Protocol(format!(
                "unexpected barrier-ack reply: {other:?}"
            ))),
        }
    }
}

/// Reads a single length-prefixed SFTP packet from `reader`.
pub async fn read_framed_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<SftpPacket, SftpError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(SftpError::TransportClosed);
        }
        Err(e) => return Err(SftpError::Io(e)),
    }
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_SFTP_PACKET_BYTES {
        return Err(SftpError::PacketTooLarge {
            len: frame_len,
            max: MAX_SFTP_PACKET_BYTES,
        });
    }
    let mut body = vec![0u8; frame_len];
    reader.read_exact(&mut body).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            SftpError::TransportClosed
        } else {
            SftpError::Io(e)
        }
    })?;
    SftpPacket::decode_body(&body)
}

async fn run_writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut rx: mpsc::Receiver<Bytes>,
    closed: Arc<AtomicBool>,
    pending: Arc<std::sync::Mutex<PendingMap>>,
) {
    while let Some(first) = rx.recv().await {
        if let Err(e) = writer.write_all(&first).await {
            debug!(error = %e, "SFTP writer failed");
            break;
        }
        // Coalesce immediately available pipelined packets before flushing.
        let mut drained = 0usize;
        while drained < 32 {
            match rx.try_recv() {
                Ok(next) => {
                    if let Err(e) = writer.write_all(&next).await {
                        debug!(error = %e, "SFTP batched write failed");
                        closed.store(true, Ordering::Release);
                        fail_all_pending(&pending);
                        return;
                    }
                    drained += 1;
                }
                Err(_) => break,
            }
        }
        if let Err(e) = writer.flush().await {
            debug!(error = %e, "SFTP flush failed");
            break;
        }
    }
    closed.store(true, Ordering::Release);
    fail_all_pending(&pending);
    let _ = writer.shutdown().await;
}

async fn run_reader_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    pending: Arc<std::sync::Mutex<PendingMap>>,
    notify_tx: NotifySender,
    closed: Arc<AtomicBool>,
) {
    loop {
        match read_framed_packet(&mut reader).await {
            Ok(pkt) => {
                // Unsolicited server-push notification: request_id == 0.
                match &pkt {
                    SftpPacket::ExtendedReply { id: 0, data } => {
                        match decode_notify_inval_payload(data) {
                            Ok(notif) => {
                                trace!(seq = notif.seq, kind = ?notif.kind, path = %notif.path, "received notify-inval push");
                                notify_tx.push_nonblocking(notif);
                            }
                            Err(e) => {
                                warn!(error = %e, "malformed unsolicited notify-inval packet");
                            }
                        }
                        continue;
                    }
                    SftpPacket::Extended {
                        id: 0,
                        request,
                        data,
                    } if request == EXT_NOTIFY_INVAL => {
                        match decode_notify_inval_payload(data) {
                            Ok(notif) => {
                                trace!(seq = notif.seq, kind = ?notif.kind, path = %notif.path, "received extended notify-inval push");
                                notify_tx.push_nonblocking(notif);
                            }
                            Err(e) => {
                                warn!(error = %e, "malformed extended notify-inval packet");
                            }
                        }
                        continue;
                    }
                    _ => {}
                }

                if let Some(id) = pkt.request_id() {
                    let waiter = pending.lock().ok().and_then(|mut map| map.remove(&id));
                    if let Some(tx) = waiter {
                        let _ = tx.send(Ok(pkt));
                    } else {
                        debug!(id, "dropping SFTP reply with no active waiter");
                    }
                } else {
                    debug!(?pkt, "ignoring unexpected SFTP packet without request_id");
                }
            }
            Err(SftpError::TransportClosed) => {
                debug!("SFTP reader reached EOF");
                break;
            }
            Err(e) => {
                warn!(error = %e, "SFTP reader error");
                break;
            }
        }
    }

    closed.store(true, Ordering::Release);
    notify_tx.close();
    fail_all_pending(&pending);
}

fn fail_all_pending(pending: &std::sync::Mutex<PendingMap>) {
    if let Ok(mut map) = pending.lock() {
        for (_, tx) in map.drain() {
            let _ = tx.send(Err(SftpError::TransportClosed));
        }
    }
}
