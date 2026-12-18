//! Authenticated typed tool broker server for sandboxed agents.
//!
//! Runs on the host side of a Berth sandbox (over a `0600` Unix domain socket
//! for Linux/WSL2 `bwrap` or a `127.0.0.1:<ephemeral>` loopback TCP socket for
//! macOS Seatbelt / Micro-VM) and exposes a narrow, policy-authorized RPC
//! surface for MeshHarbor operations without leaking host credentials, host
//! paths, or raw SSH flags into the sandbox.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::berth::{BerthError, write_private_file_atomic};
use crate::tool_policy::{MeshOp, RegisteredMeshPeer, SessionToolPolicy, ToolsMode};

pub const GUEST_TOOL_SOCK: &str = "/run/berth/tools.sock";
pub const GUEST_TOOL_TOKEN_FILE: &str = "/run/berth/tools.token";
pub const GUEST_TOOL_BIN_DIR: &str = "/run/berth/tools-bin";
pub const TOOL_SOCK_ENV: &str = "BERTH_TOOL_SOCK";
pub const TOOL_PORT_ENV: &str = "BERTH_TOOL_PORT";
pub const TOOL_TOKEN_FILE_ENV: &str = "BERTH_TOOL_TOKEN_FILE";
pub const TOOL_TOKEN_ENV: &str = "BERTH_TOOL_TOKEN";

const MAX_RPC_LINE_BYTES: usize = 256 * 1024;
const MAX_SSH_COMMAND_BYTES: usize = 128 * 1024;
const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(2);
const STREAM_CHANNEL_CAPACITY: usize = 64;
const MAX_ERROR_MESSAGE_LEN: usize = 300;
const MIN_PTY_COLS: u32 = 20;
const MAX_PTY_COLS: u32 = 500;
const MIN_PTY_ROWS: u32 = 5;
const MAX_PTY_ROWS: u32 = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolAuth {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ToolRequest {
    MeshStatus,
    MeshPeers,
    MeshDescribe {
        target: String,
    },
    MeshSshExec {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
    },
    MeshSshPty {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        #[serde(default)]
        term: String,
        cols: u32,
        rows: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
    },
    MeshCpUpload {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        local_path: String,
        remote_path: String,
        #[serde(default)]
        overwrite: bool,
    },
    MeshCpDownload {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        remote_path: String,
        local_path: String,
        #[serde(default)]
        overwrite: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToolClientFrame {
    Stdin { data_b64: String },
    StdinEof,
    Resize { cols: u32, rows: u32 },
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToolServerFrame {
    Ready,
    OkJson { data: serde_json::Value },
    Stdout { data_b64: String },
    Stderr { data_b64: String },
    Exit { outcome: RemoteExitOutcome },
    Error { error: BrokerErrorPayload },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteExitOutcome {
    RemoteExit { code: u32 },
    RemoteSignal { signal: String },
    TimedOut,
    Revoked,
    Cancelled,
    RemoteOutcomeUnknown { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    None,
    Cancelled,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerErrorPayload {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub retryable: bool,
}

impl BrokerErrorPayload {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        target: Option<String>,
        retryable: bool,
    ) -> Self {
        Self {
            code: code.into(),
            message: sanitize_error_message(&message.into()),
            target: target.and_then(|t| sanitize_target_label(&t)),
            retryable,
        }
    }
}

#[derive(Debug, Clone)]
pub enum BrokerTransportConfig {
    #[cfg(unix)]
    UnixSocket {
        sock_path: PathBuf,
        token_path: PathBuf,
    },
    LoopbackTcp {
        token_path: PathBuf,
    },
}

/// Sanitize a terminal type against the strict allowlist, falling back to `"xterm-256color"`.
pub fn sanitize_term(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "xterm-256color"
        | "xterm"
        | "vt100"
        | "screen-256color"
        | "tmux-256color"
        | "alacritty"
        | "kitty"
        | "dumb" => trimmed.to_string(),
        _ => "xterm-256color".to_string(),
    }
}

struct BrokerState {
    policy: Arc<SessionToolPolicy>,
    token_digest: [u8; 32],
    revoked: Arc<AtomicBool>,
    revoke_tx: watch::Sender<bool>,
    semaphore: Arc<Semaphore>,
    session_bytes_used: Arc<AtomicU64>,
    #[cfg(unix)]
    expected_euid: u32,
}

enum BrokerListener {
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
    Tcp(TcpListener),
}

pub struct ToolBrokerHandle {
    tool_token: String,
    unix_sock_path: Option<PathBuf>,
    tcp_port: Option<u16>,
    token_path: PathBuf,
    state: Arc<BrokerState>,
    stop_tx: watch::Sender<bool>,
    server_thread: Option<JoinHandle<()>>,
    cleaned_up: bool,
}

impl ToolBrokerHandle {
    pub fn start(
        policy: SessionToolPolicy,
        transport: BrokerTransportConfig,
    ) -> Result<Self, BerthError> {
        let token_path = match &transport {
            #[cfg(unix)]
            BrokerTransportConfig::UnixSocket { token_path, .. } => token_path.clone(),
            BrokerTransportConfig::LoopbackTcp { token_path } => token_path.clone(),
        };

        validate_not_symlink_or_dir(&token_path, "tool broker token path")?;

        let tool_token = generate_tool_token();
        let token_digest = sha256_bytes(tool_token.as_bytes());

        write_private_file_atomic(&token_path, tool_token.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o400)) {
                let _ = fs::remove_file(&token_path);
                return Err(BerthError::Io(format!(
                    "failed to set 0400 permissions on tool token file: {err}"
                )));
            }
        }

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("berth-tool-broker-worker")
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                let _ = fs::remove_file(&token_path);
                return Err(BerthError::Io(format!(
                    "failed to initialize tool broker Tokio runtime: {err}"
                )));
            }
        };

        let (listener, unix_sock_path, tcp_port) = match transport {
            #[cfg(unix)]
            BrokerTransportConfig::UnixSocket { sock_path, .. } => {
                match bind_unix_listener(&runtime, &sock_path) {
                    Ok(unix_listener) => {
                        (BrokerListener::Unix(unix_listener), Some(sock_path), None)
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&token_path);
                        return Err(err);
                    }
                }
            }
            BrokerTransportConfig::LoopbackTcp { .. } => {
                match bind_loopback_tcp_listener(&runtime) {
                    Ok((tcp_listener, port)) => {
                        (BrokerListener::Tcp(tcp_listener), None, Some(port))
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&token_path);
                        return Err(err);
                    }
                }
            }
        };

        let (revoke_tx, _revoke_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(false);
        let max_concurrent_ops = policy.max_concurrent_ops;

        let state = Arc::new(BrokerState {
            policy: Arc::new(policy),
            token_digest,
            revoked: Arc::new(AtomicBool::new(false)),
            revoke_tx,
            semaphore: Arc::new(Semaphore::new(max_concurrent_ops)),
            session_bytes_used: Arc::new(AtomicU64::new(0)),
            #[cfg(unix)]
            expected_euid: rustix::process::geteuid().as_raw(),
        });

        let thread_state = Arc::clone(&state);
        let server_thread = match thread::Builder::new()
            .name("berth-tool-broker".into())
            .spawn(move || {
                runtime.block_on(run_broker_server(listener, thread_state, stop_rx));
                runtime.shutdown_timeout(Duration::from_millis(250));
            }) {
            Ok(handle) => handle,
            Err(err) => {
                if let Some(ref sock) = unix_sock_path {
                    let _ = fs::remove_file(sock);
                }
                let _ = fs::remove_file(&token_path);
                return Err(BerthError::Io(format!(
                    "failed to spawn tool broker thread: {err}"
                )));
            }
        };

        Ok(Self {
            tool_token,
            unix_sock_path,
            tcp_port,
            token_path,
            state,
            stop_tx,
            server_thread: Some(server_thread),
            cleaned_up: false,
        })
    }

    pub fn tool_token(&self) -> &str {
        &self.tool_token
    }

    pub fn unix_sock_path(&self) -> Option<&Path> {
        self.unix_sock_path.as_deref()
    }

    pub fn tcp_port(&self) -> Option<u16> {
        self.tcp_port
    }

    pub fn token_path(&self) -> &Path {
        &self.token_path
    }

    pub fn policy(&self) -> &SessionToolPolicy {
        self.state.policy.as_ref()
    }

    pub fn revoke(&self) {
        self.state.revoked.store(true, Ordering::SeqCst);
        let _ = self.state.revoke_tx.send(true);
    }

    pub fn shutdown(&mut self) {
        self.revoke();
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.server_thread.take() {
            let _ = handle.join();
        }
        if !self.cleaned_up {
            self.cleaned_up = true;
            if let Some(ref sock_path) = self.unix_sock_path {
                let _ = fs::remove_file(sock_path);
            }
            let _ = fs::remove_file(&self.token_path);
        }
    }
}

impl Drop for ToolBrokerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn validate_not_symlink_or_dir(path: &Path, label: &str) -> Result<(), BerthError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() || meta.file_type().is_symlink() {
                return Err(BerthError::Io(format!(
                    "refusing to overwrite directory or symlink at {label}"
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BerthError::Io(format!("failed to inspect {label}: {err}"))),
    }
}

#[cfg(unix)]
fn bind_unix_listener(
    runtime: &tokio::runtime::Runtime,
    sock_path: &Path,
) -> Result<tokio::net::UnixListener, BerthError> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = sock_path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.is_dir() || meta.file_type().is_symlink() {
                return Err(BerthError::Io(
                    "refusing to bind tool broker unix socket over directory or symlink".into(),
                ));
            }
            fs::remove_file(sock_path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(BerthError::Io(err.to_string())),
    }

    let listener = runtime
        .block_on(async { tokio::net::UnixListener::bind(sock_path) })
        .map_err(|err| BerthError::Io(format!("failed to bind tool broker unix socket: {err}")))?;

    if let Err(err) = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(sock_path);
        return Err(BerthError::Io(format!(
            "failed to set 0600 permissions on tool broker unix socket: {err}"
        )));
    }

    Ok(listener)
}

fn bind_loopback_tcp_listener(
    runtime: &tokio::runtime::Runtime,
) -> Result<(TcpListener, u16), BerthError> {
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = runtime
        .block_on(async { TcpListener::bind(bind_addr).await })
        .map_err(|err| BerthError::Io(format!("failed to bind tool broker TCP listener: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| BerthError::Io(format!("failed to query tool broker TCP port: {err}")))?
        .port();
    Ok((listener, port))
}

fn generate_tool_token() -> String {
    let bytes: [u8; 32] = rand::random();
    let mut out = String::with_capacity("ags-tool-".len() + 64);
    out.push_str("ags-tool-");
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[inline(never)]
fn constant_time_eq_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    std::hint::black_box(diff) == 0
}

async fn run_broker_server(
    listener: BrokerListener,
    state: Arc<BrokerState>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        if *stop_rx.borrow() {
            break;
        }
        match &listener {
            #[cfg(unix)]
            BrokerListener::Unix(unix_listener) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    accepted = unix_listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let conn_state = Arc::clone(&state);
                                tasks.spawn(async move {
                                    handle_unix_connection(stream, conn_state).await;
                                });
                            }
                            Err(err) => {
                                tracing::debug!(error = %err, "tool broker unix accept error");
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
            BrokerListener::Tcp(tcp_listener) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    accepted = tcp_listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                if !peer_addr.ip().is_loopback() {
                                    tracing::warn!("tool broker rejected non-loopback TCP peer");
                                    continue;
                                }
                                let _ = stream.set_nodelay(true);
                                let conn_state = Arc::clone(&state);
                                tasks.spawn(async move {
                                    handle_stream(stream, conn_state).await;
                                });
                            }
                            Err(err) => {
                                tracing::debug!(error = %err, "tool broker TCP accept error");
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
        }
    }

    drop(listener);

    let deadline = Instant::now() + SHUTDOWN_GRACE_PERIOD;
    while !tasks.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            tasks.abort_all();
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        match timeout(remaining, tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                tasks.abort_all();
                break;
            }
        }
    }
}

#[cfg(unix)]
async fn handle_unix_connection(mut stream: tokio::net::UnixStream, state: Arc<BrokerState>) {
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == state.expected_euid => {}
        Ok(_) => {
            tracing::warn!("tool broker rejected unix peer with mismatched effective UID");
            let _ = write_server_frame(
                &mut stream,
                &ToolServerFrame::Error {
                    error: BrokerErrorPayload::new(
                        "AUTH_FAILED",
                        "peer credential verification failed",
                        None,
                        false,
                    ),
                },
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {}
        Err(_) => {
            return;
        }
    }

    handle_stream(stream, state).await;
}

enum ReadLineResult {
    Line(String),
    Eof,
    TooLong,
    Io,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> ReadLineResult {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf().await {
            Ok(bytes) => bytes,
            Err(_) => return ReadLineResult::Io,
        };
        if available.is_empty() {
            if buf.is_empty() {
                return ReadLineResult::Eof;
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let consume_len = pos + 1;
            if buf.len().saturating_add(consume_len) > max_bytes {
                reader.consume(consume_len);
                return ReadLineResult::TooLong;
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(consume_len);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            break;
        }
        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return ReadLineResult::TooLong;
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    match String::from_utf8(buf) {
        Ok(line) => ReadLineResult::Line(line),
        Err(_) => ReadLineResult::Io,
    }
}

async fn write_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ToolServerFrame,
) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(frame).map_err(io::Error::other)?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await
}

async fn send_error_and_close<W: AsyncWrite + Unpin>(writer: &mut W, error: BrokerErrorPayload) {
    let _ = write_server_frame(
        writer,
        &ToolServerFrame::Error {
            error: sanitize_broker_error(error),
        },
    )
    .await;
    let _ = writer.shutdown().await;
}

fn is_revoked(state: &BrokerState) -> bool {
    state.revoked.load(Ordering::SeqCst) || *state.revoke_tx.borrow()
}

fn session_revoked_error() -> BrokerErrorPayload {
    BrokerErrorPayload::new(
        "SESSION_REVOKED",
        "tool broker session has been revoked",
        None,
        false,
    )
}

fn clamp_timeout_secs(requested: Option<u64>, peer_max: u64) -> u64 {
    let max_secs = peer_max.max(1);
    let min_secs = 5u64.min(max_secs);
    requested.unwrap_or(max_secs).clamp(min_secs, max_secs)
}

async fn run_cancellable_unary<F>(
    revoke_rx: &mut watch::Receiver<bool>,
    fut: F,
) -> Result<serde_json::Value, BrokerErrorPayload>
where
    F: std::future::Future<Output = Result<serde_json::Value, BrokerErrorPayload>>,
{
    if *revoke_rx.borrow() {
        return Err(session_revoked_error());
    }
    tokio::pin!(fut);
    tokio::select! {
        biased;
        _ = wait_for_revocation(revoke_rx) => Err(session_revoked_error()),
        res = &mut fut => res,
    }
}

async fn wait_for_revocation(revoke_rx: &mut watch::Receiver<bool>) {
    if *revoke_rx.borrow() {
        return;
    }
    loop {
        if revoke_rx.changed().await.is_err() || *revoke_rx.borrow() {
            return;
        }
    }
}

async fn handle_stream<S>(stream: S, state: Arc<BrokerState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut revoke_rx = state.revoke_tx.subscribe();

    // 1. Auth handshake (5-second timeout).
    let auth_line = match timeout(
        AUTH_HANDSHAKE_TIMEOUT,
        read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES),
    )
    .await
    {
        Ok(ReadLineResult::Line(line)) => line,
        Ok(ReadLineResult::TooLong) => {
            send_error_and_close(
                &mut writer,
                BrokerErrorPayload::new(
                    "AUTH_FAILED",
                    "authentication frame too large",
                    None,
                    false,
                ),
            )
            .await;
            return;
        }
        Ok(ReadLineResult::Eof | ReadLineResult::Io) => return,
        Err(_) => {
            send_error_and_close(
                &mut writer,
                BrokerErrorPayload::new(
                    "AUTH_FAILED",
                    "authentication handshake timed out",
                    None,
                    false,
                ),
            )
            .await;
            return;
        }
    };

    let auth: ToolAuth = match serde_json::from_str(&auth_line) {
        Ok(parsed) => parsed,
        Err(_) => {
            send_error_and_close(
                &mut writer,
                BrokerErrorPayload::new("AUTH_FAILED", "invalid authentication frame", None, false),
            )
            .await;
            return;
        }
    };

    if auth.token.is_empty()
        || !constant_time_eq_digest(&sha256_bytes(auth.token.as_bytes()), &state.token_digest)
    {
        send_error_and_close(
            &mut writer,
            BrokerErrorPayload::new("AUTH_FAILED", "invalid authentication token", None, false),
        )
        .await;
        return;
    }

    // 2. Check revocation before acquiring concurrency slot.
    if is_revoked(&state) {
        send_error_and_close(&mut writer, session_revoked_error()).await;
        return;
    }

    // 3. Acquire concurrency permit (non-blocking fail-fast).
    let Ok(_permit) = Arc::clone(&state.semaphore).try_acquire_owned() else {
        send_error_and_close(
            &mut writer,
            BrokerErrorPayload::new(
                "CONCURRENCY_LIMIT",
                "maximum concurrent tool operations reached",
                None,
                true,
            ),
        )
        .await;
        return;
    };

    // 4. Read second JSON line as ToolRequest (10-second timeout, cancellable on revocation).
    let request_line = tokio::select! {
        biased;
        _ = wait_for_revocation(&mut revoke_rx) => {
            send_error_and_close(&mut writer, session_revoked_error()).await;
            return;
        }
        res = timeout(REQUEST_READ_TIMEOUT, read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES)) => {
            match res {
                Ok(ReadLineResult::Line(line)) => line,
                Ok(ReadLineResult::TooLong) => {
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(
                            "INVALID_REQUEST",
                            "request frame exceeds maximum allowed size",
                            None,
                            false,
                        ),
                    )
                    .await;
                    return;
                }
                Ok(ReadLineResult::Eof | ReadLineResult::Io) => return,
                Err(_) => {
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(
                            "REQUEST_TIMEOUT",
                            "timed out waiting for tool request",
                            None,
                            true,
                        ),
                    )
                    .await;
                    return;
                }
            }
        }
    };

    let request: ToolRequest = match serde_json::from_str(&request_line) {
        Ok(req) => req,
        Err(_) => {
            send_error_and_close(
                &mut writer,
                BrokerErrorPayload::new("INVALID_REQUEST", "malformed tool request", None, false),
            )
            .await;
            return;
        }
    };

    if is_revoked(&state) {
        send_error_and_close(&mut writer, session_revoked_error()).await;
        return;
    }

    // 5. Authorize and dispatch strictly against SessionToolPolicy.
    dispatch_request(request, reader, writer, state, revoke_rx).await;
}

fn require_tools_enabled(policy: &SessionToolPolicy) -> Result<(), BrokerErrorPayload> {
    if policy.mode == ToolsMode::Off {
        return Err(BrokerErrorPayload::new(
            "TOOLS_DISABLED",
            "tool broker is disabled for this session",
            None,
            false,
        ));
    }
    Ok(())
}

const LIVE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

async fn wait_op_cancelled(cancel_rx: &mut watch::Receiver<CancelReason>) -> CancelReason {
    let cur = *cancel_rx.borrow();
    if cur != CancelReason::None {
        return cur;
    }
    loop {
        if cancel_rx.changed().await.is_err() {
            return CancelReason::Cancelled;
        }
        let next = *cancel_rx.borrow();
        if next != CancelReason::None {
            return next;
        }
    }
}

fn cancel_reason_to_broker_error(reason: CancelReason) -> BrokerErrorPayload {
    match reason {
        CancelReason::Revoked => session_revoked_error(),
        CancelReason::Cancelled | CancelReason::None => BrokerErrorPayload::new(
            "REQUEST_CANCELLED",
            "tool operation cancelled by client",
            None,
            false,
        ),
    }
}

async fn resolve_authorized_peer_async(
    policy: &SessionToolPolicy,
    target: &str,
    op: MeshOp,
    cancel_rx: &mut watch::Receiver<CancelReason>,
    discovery_timeout: Duration,
) -> Result<RegisteredMeshPeer, BrokerErrorPayload> {
    require_tools_enabled(policy)?;
    let initial_cancel = *cancel_rx.borrow();
    if initial_cancel != CancelReason::None {
        return Err(cancel_reason_to_broker_error(initial_cancel));
    }
    if let Some(peer) = policy.resolve_peer(target) {
        if let Err((code, msg)) = policy.check_op(peer, op) {
            return Err(BrokerErrorPayload::new(
                code,
                msg,
                Some(peer.alias.clone()),
                false,
            ));
        }
        return Ok(peer.clone());
    }
    if policy.meshharbor_auto.is_none() {
        return Err(BrokerErrorPayload::new(
            "TARGET_NOT_ALLOWED",
            "target is not registered or not allowed in this session",
            None,
            false,
        ));
    }
    tokio::select! {
        biased;
        reason = wait_op_cancelled(cancel_rx) => Err(cancel_reason_to_broker_error(reason)),
        _ = tokio::time::sleep(discovery_timeout) => Err(BrokerErrorPayload::new(
            "DISCOVERY_TIMEOUT",
            "timed out resolving MeshHarbor peer from local daemon",
            None,
            true,
        )),
        res = crate::mh_adapter::resolve_live_authorized_peer(policy, target, op) => res,
    }
}

async fn dispatch_request<R, W>(
    request: ToolRequest,
    reader: BufReader<R>,
    mut writer: W,
    state: Arc<BrokerState>,
    mut revoke_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    match request {
        ToolRequest::MeshStatus => {
            if let Err(err) = require_tools_enabled(&state.policy) {
                send_error_and_close(&mut writer, err).await;
                return;
            }
            let status_allowed = state.policy.is_global_op_allowed(MeshOp::Status);
            if !status_allowed {
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "POLICY_DENIED",
                        "mesh status operation is not permitted for this session",
                        None,
                        false,
                    ),
                )
                .await;
                return;
            }

            let res = run_cancellable_unary(
                &mut revoke_rx,
                crate::mh_adapter::handle_mesh_status(&state.policy),
            )
            .await;
            finish_unary(&mut writer, res).await;
        }

        ToolRequest::MeshPeers => {
            if let Err(err) = require_tools_enabled(&state.policy) {
                send_error_and_close(&mut writer, err).await;
                return;
            }
            let peers_allowed = state.policy.is_global_op_allowed(MeshOp::Peers);
            if !peers_allowed {
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "POLICY_DENIED",
                        "mesh peers operation is not permitted for this session",
                        None,
                        false,
                    ),
                )
                .await;
                return;
            }

            let res = run_cancellable_unary(
                &mut revoke_rx,
                crate::mh_adapter::handle_mesh_peers(&state.policy),
            )
            .await;
            finish_unary(&mut writer, res).await;
        }

        ToolRequest::MeshDescribe { target } => {
            if let Err(err) = require_tools_enabled(&state.policy) {
                send_error_and_close(&mut writer, err).await;
                return;
            }
            if let Some(peer) = state.policy.resolve_peer(&target) {
                if let Err((code, msg)) = state.policy.check_op(peer, MeshOp::Describe) {
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(code, msg, Some(peer.alias.clone()), false),
                    )
                    .await;
                    return;
                }
            } else if state.policy.meshharbor_auto.is_none() {
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "TARGET_NOT_ALLOWED",
                        "target is not registered or not allowed in this session",
                        None,
                        false,
                    ),
                )
                .await;
                return;
            } else if state.policy.is_peer_denied(&target, &target) {
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "TARGET_NOT_ALLOWED",
                        "target is denied by session tool policy",
                        None,
                        false,
                    ),
                )
                .await;
                return;
            } else if !state.policy.is_global_op_allowed(MeshOp::Describe) {
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "OPERATION_DENIED",
                        "operation `describe` is not permitted in this session",
                        None,
                        false,
                    ),
                )
                .await;
                return;
            }

            let res = run_cancellable_unary(
                &mut revoke_rx,
                crate::mh_adapter::handle_mesh_describe(&state.policy, &target),
            )
            .await;
            finish_unary(&mut writer, res).await;
        }

        ToolRequest::MeshSshExec {
            target,
            user,
            command,
            timeout_secs,
        } => {
            let started = Instant::now();
            let (client_tx, client_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let setup_ready = Arc::new(AtomicBool::new(false));
            let (op_cancel_tx, mut op_cancel_rx) = watch::channel(if *revoke_rx.borrow() {
                CancelReason::Revoked
            } else {
                CancelReason::None
            });
            let reader_task = tokio::spawn(pump_client_frames(
                reader,
                client_tx,
                revoke_rx.clone(),
                op_cancel_tx,
                Arc::clone(&setup_ready),
            ));

            let policy_max_secs = state
                .policy
                .resolve_peer(&target)
                .map(|p| p.max_session_seconds)
                .or_else(|| {
                    state
                        .policy
                        .meshharbor_auto
                        .as_ref()
                        .map(|a| a.max_session_seconds)
                })
                .unwrap_or(15);
            let discovery_budget = Duration::from_secs(
                clamp_timeout_secs(timeout_secs, policy_max_secs).min(15),
            );
            let peer = match resolve_authorized_peer_async(
                &state.policy,
                &target,
                MeshOp::SshExec,
                &mut op_cancel_rx,
                discovery_budget,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    reader_task.abort();
                    send_error_and_close(&mut writer, err).await;
                    return;
                }
            };
            let ssh_user = match state.policy.resolve_ssh_user(&peer, user.as_deref()) {
                Ok(u) => u,
                Err((code, msg)) => {
                    reader_task.abort();
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(code, msg, Some(peer.alias.clone()), false),
                    )
                    .await;
                    return;
                }
            };
            if command.trim().is_empty() {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "INVALID_REQUEST",
                        "remote command must not be empty",
                        Some(peer.alias.clone()),
                        false,
                    ),
                )
                .await;
                return;
            }
            if command.len() > MAX_SSH_COMMAND_BYTES {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "INVALID_REQUEST",
                        "remote command exceeds 128 KiB limit",
                        Some(peer.alias.clone()),
                        false,
                    ),
                )
                .await;
                return;
            }
            if command.contains('\0') {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "INVALID_REQUEST",
                        "remote command must not contain NUL bytes",
                        Some(peer.alias.clone()),
                        false,
                    ),
                )
                .await;
                return;
            }

            let total_budget =
                Duration::from_secs(clamp_timeout_secs(timeout_secs, peer.max_session_seconds));
            let Some(remaining) = total_budget.checked_sub(started.elapsed()) else {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "SSH_SESSION_TIMEOUT",
                        "peer resolution exhausted the requested session timeout",
                        Some(peer.alias.clone()),
                        true,
                    ),
                )
                .await;
                return;
            };
            if remaining.is_zero() {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "SSH_SESSION_TIMEOUT",
                        "peer resolution exhausted the requested session timeout",
                        Some(peer.alias.clone()),
                        true,
                    ),
                )
                .await;
                return;
            }
            // Round UP inner seconds so `mh_adapter` never fires early while the outer
            // `timeout(remaining, ...)` enforces the exact sub-second `total_budget` deadline.
            let effective_timeout = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() > 0))
                .max(1);
            let (server_tx, server_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let writer_task = tokio::spawn(pump_server_frames(writer, server_rx));

            let outcome = match timeout(
                remaining,
                crate::mh_adapter::handle_mesh_ssh_exec(
                    &state.policy,
                    &peer,
                    &ssh_user,
                    &command,
                    effective_timeout,
                    client_rx,
                    server_tx,
                    op_cancel_rx,
                    setup_ready,
                ),
            )
            .await
            {
                Ok(out) => out,
                Err(_) => RemoteExitOutcome::TimedOut,
            };

            reader_task.abort();
            if let Ok(mut writer) = writer_task.await {
                let _ = write_server_frame(&mut writer, &ToolServerFrame::Exit { outcome }).await;
                let _ = writer.shutdown().await;
            }
        }

        ToolRequest::MeshSshPty {
            target,
            user,
            term,
            cols,
            rows,
            timeout_secs,
        } => {
            let started = Instant::now();
            let (client_tx, client_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let setup_ready = Arc::new(AtomicBool::new(false));
            let (op_cancel_tx, mut op_cancel_rx) = watch::channel(if *revoke_rx.borrow() {
                CancelReason::Revoked
            } else {
                CancelReason::None
            });
            let reader_task = tokio::spawn(pump_client_frames(
                reader,
                client_tx,
                revoke_rx.clone(),
                op_cancel_tx,
                Arc::clone(&setup_ready),
            ));

            let policy_max_secs = state
                .policy
                .resolve_peer(&target)
                .map(|p| p.max_session_seconds)
                .or_else(|| {
                    state
                        .policy
                        .meshharbor_auto
                        .as_ref()
                        .map(|a| a.max_session_seconds)
                })
                .unwrap_or(15);
            let discovery_budget = Duration::from_secs(
                clamp_timeout_secs(timeout_secs, policy_max_secs).min(15),
            );
            let peer = match resolve_authorized_peer_async(
                &state.policy,
                &target,
                MeshOp::SshPty,
                &mut op_cancel_rx,
                discovery_budget,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    reader_task.abort();
                    send_error_and_close(&mut writer, err).await;
                    return;
                }
            };
            let ssh_user = match state.policy.resolve_ssh_user(&peer, user.as_deref()) {
                Ok(u) => u,
                Err((code, msg)) => {
                    reader_task.abort();
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(code, msg, Some(peer.alias.clone()), false),
                    )
                    .await;
                    return;
                }
            };

            let clean_term = sanitize_term(&term);
            let clamped_cols = cols.clamp(MIN_PTY_COLS, MAX_PTY_COLS);
            let clamped_rows = rows.clamp(MIN_PTY_ROWS, MAX_PTY_ROWS);
            let total_budget =
                Duration::from_secs(clamp_timeout_secs(timeout_secs, peer.max_session_seconds));
            let Some(remaining) = total_budget.checked_sub(started.elapsed()) else {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "SSH_SESSION_TIMEOUT",
                        "peer resolution exhausted the requested session timeout",
                        Some(peer.alias.clone()),
                        true,
                    ),
                )
                .await;
                return;
            };
            if remaining.is_zero() {
                reader_task.abort();
                send_error_and_close(
                    &mut writer,
                    BrokerErrorPayload::new(
                        "SSH_SESSION_TIMEOUT",
                        "peer resolution exhausted the requested session timeout",
                        Some(peer.alias.clone()),
                        true,
                    ),
                )
                .await;
                return;
            }
            // Round UP inner seconds so `mh_adapter` never fires early while the outer
            // `timeout(remaining, ...)` enforces the exact sub-second `total_budget` deadline.
            let effective_timeout = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() > 0))
                .max(1);

            let (server_tx, server_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let writer_task = tokio::spawn(pump_server_frames(writer, server_rx));

            let outcome = match timeout(
                remaining,
                crate::mh_adapter::handle_mesh_ssh_pty(
                    &state.policy,
                    &peer,
                    &ssh_user,
                    &clean_term,
                    clamped_cols,
                    clamped_rows,
                    effective_timeout,
                    client_rx,
                    server_tx,
                    op_cancel_rx,
                    setup_ready,
                ),
            )
            .await
            {
                Ok(out) => out,
                Err(_) => RemoteExitOutcome::TimedOut,
            };

            reader_task.abort();
            if let Ok(mut writer) = writer_task.await {
                let _ = write_server_frame(&mut writer, &ToolServerFrame::Exit { outcome }).await;
                let _ = writer.shutdown().await;
            }
        }

        ToolRequest::MeshCpUpload {
            target,
            user,
            local_path,
            remote_path,
            overwrite,
        } => {
            let (op_cancel_tx, mut op_cancel_rx) = watch::channel(if *revoke_rx.borrow() {
                CancelReason::Revoked
            } else {
                CancelReason::None
            });
            let cancel_monitor = tokio::spawn(monitor_cancellable_unary_client(
                reader,
                op_cancel_tx,
                revoke_rx,
            ));

            let peer = match resolve_authorized_peer_async(
                &state.policy,
                &target,
                MeshOp::CpUpload,
                &mut op_cancel_rx,
                LIVE_DISCOVERY_TIMEOUT,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    cancel_monitor.abort();
                    send_error_and_close(&mut writer, err).await;
                    return;
                }
            };
            let ssh_user = match state.policy.resolve_ssh_user(&peer, user.as_deref()) {
                Ok(u) => u,
                Err((code, msg)) => {
                    cancel_monitor.abort();
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(code, msg, Some(peer.alias.clone()), false),
                    )
                    .await;
                    return;
                }
            };

            let res = crate::mh_adapter::handle_mesh_cp_upload(
                &state.policy,
                &peer,
                &ssh_user,
                &local_path,
                &remote_path,
                overwrite,
                Arc::clone(&state.session_bytes_used),
                op_cancel_rx,
            )
            .await;
            cancel_monitor.abort();
            finish_unary(&mut writer, res).await;
        }

        ToolRequest::MeshCpDownload {
            target,
            user,
            remote_path,
            local_path,
            overwrite,
        } => {
            let (op_cancel_tx, mut op_cancel_rx) = watch::channel(if *revoke_rx.borrow() {
                CancelReason::Revoked
            } else {
                CancelReason::None
            });
            let cancel_monitor = tokio::spawn(monitor_cancellable_unary_client(
                reader,
                op_cancel_tx,
                revoke_rx,
            ));

            let peer = match resolve_authorized_peer_async(
                &state.policy,
                &target,
                MeshOp::CpDownload,
                &mut op_cancel_rx,
                LIVE_DISCOVERY_TIMEOUT,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    cancel_monitor.abort();
                    send_error_and_close(&mut writer, err).await;
                    return;
                }
            };
            let ssh_user = match state.policy.resolve_ssh_user(&peer, user.as_deref()) {
                Ok(u) => u,
                Err((code, msg)) => {
                    cancel_monitor.abort();
                    send_error_and_close(
                        &mut writer,
                        BrokerErrorPayload::new(code, msg, Some(peer.alias.clone()), false),
                    )
                    .await;
                    return;
                }
            };

            let res = crate::mh_adapter::handle_mesh_cp_download(
                &state.policy,
                &peer,
                &ssh_user,
                &remote_path,
                &local_path,
                overwrite,
                Arc::clone(&state.session_bytes_used),
                op_cancel_rx,
            )
            .await;
            cancel_monitor.abort();
            finish_unary(&mut writer, res).await;
        }
    }
}

async fn finish_unary<W: AsyncWrite + Unpin>(
    writer: &mut W,
    res: Result<serde_json::Value, BrokerErrorPayload>,
) {
    match res {
        Ok(data) => {
            let _ = write_server_frame(writer, &ToolServerFrame::OkJson { data }).await;
            let _ = writer.shutdown().await;
        }
        Err(error) => {
            send_error_and_close(writer, error).await;
        }
    }
}

async fn pump_client_frames<R: AsyncRead + Unpin>(
    mut reader: BufReader<R>,
    client_tx: mpsc::Sender<ToolClientFrame>,
    mut revoke_rx: watch::Receiver<bool>,
    op_cancel_tx: watch::Sender<CancelReason>,
    setup_ready: Arc<AtomicBool>,
) {
    let mut seen_stdin_eof = false;
    loop {
        let line_res = tokio::select! {
            biased;
            _ = wait_for_revocation(&mut revoke_rx) => {
                let _ = op_cancel_tx.send(CancelReason::Revoked);
                let _ = client_tx.try_send(ToolClientFrame::Cancel);
                break;
            }
            res = read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES) => res,
        };

        match line_res {
            ReadLineResult::Line(line) => {
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(mut frame) = serde_json::from_str::<ToolClientFrame>(&line) else {
                    let _ = op_cancel_tx.send(CancelReason::Cancelled);
                    let _ = client_tx.try_send(ToolClientFrame::Cancel);
                    break;
                };
                let is_cancel = matches!(frame, ToolClientFrame::Cancel);
                match &mut frame {
                    ToolClientFrame::StdinEof => {
                        seen_stdin_eof = true;
                    }
                    ToolClientFrame::Resize { cols, rows } => {
                        *cols = (*cols).clamp(MIN_PTY_COLS, MAX_PTY_COLS);
                        *rows = (*rows).clamp(MIN_PTY_ROWS, MAX_PTY_ROWS);
                    }
                    ToolClientFrame::Cancel => {
                        let _ = op_cancel_tx.send(CancelReason::Cancelled);
                    }
                    ToolClientFrame::Stdin { .. } => {}
                }
                if is_cancel {
                    let _ = client_tx.try_send(frame);
                    break;
                }
                // Before the SSH session signals `setup_ready`, NEVER block awaiting capacity on
                // `client_tx` — otherwise a premature stdin burst could stall reading a subsequent
                // `Cancel` frame or transport EOF during slow connection setup.
                if !setup_ready.load(Ordering::Acquire) {
                    match client_tx.try_send(frame) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            let _ = op_cancel_tx.send(CancelReason::Cancelled);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                } else {
                    let sent = tokio::select! {
                        biased;
                        _ = wait_for_revocation(&mut revoke_rx) => {
                            let _ = op_cancel_tx.send(CancelReason::Revoked);
                            false
                        }
                        res = client_tx.send(frame) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
            }
            ReadLineResult::Eof => {
                // Keep-open client protocol: transport EOF means the client exited or died.
                // Signal operation cancellation immediately so in-flight setup or execution stops.
                let _ = op_cancel_tx.send(CancelReason::Cancelled);
                if !seen_stdin_eof {
                    let _ = client_tx.try_send(ToolClientFrame::StdinEof);
                }
                let _ = client_tx.try_send(ToolClientFrame::Cancel);
                break;
            }
            ReadLineResult::TooLong | ReadLineResult::Io => {
                let _ = op_cancel_tx.send(CancelReason::Cancelled);
                let _ = client_tx.try_send(ToolClientFrame::Cancel);
                break;
            }
        }
    }
}

async fn monitor_cancellable_unary_client<R: AsyncRead + Unpin>(
    mut reader: BufReader<R>,
    op_cancel_tx: watch::Sender<CancelReason>,
    mut revoke_rx: watch::Receiver<bool>,
) {
    loop {
        let line_res = tokio::select! {
            biased;
            _ = wait_for_revocation(&mut revoke_rx) => {
                let _ = op_cancel_tx.send(CancelReason::Revoked);
                break;
            }
            res = read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES) => res,
        };

        match line_res {
            ReadLineResult::Line(line) => {
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<ToolClientFrame>(&line) {
                    Ok(ToolClientFrame::Cancel) | Err(_) => {
                        let _ = op_cancel_tx.send(CancelReason::Cancelled);
                        break;
                    }
                    Ok(_) => {}
                }
            }
            ReadLineResult::Eof | ReadLineResult::TooLong | ReadLineResult::Io => {
                let _ = op_cancel_tx.send(CancelReason::Cancelled);
                break;
            }
        }
    }
}

async fn pump_server_frames<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut server_rx: mpsc::Receiver<ToolServerFrame>,
) -> W {
    while let Some(frame) = server_rx.recv().await {
        let safe_frame = match frame {
            ToolServerFrame::Error { error } => ToolServerFrame::Error {
                error: sanitize_broker_error(error),
            },
            other => other,
        };
        if write_server_frame(&mut writer, &safe_frame).await.is_err() {
            break;
        }
    }
    writer
}

fn sanitize_broker_error(error: BrokerErrorPayload) -> BrokerErrorPayload {
    let clean_code = if error.code.is_empty()
        || !error
            .code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        "BROKER_ERROR".to_string()
    } else {
        error.code
    };
    BrokerErrorPayload {
        code: clean_code,
        message: sanitize_error_message(&error.message),
        target: error.target.and_then(|t| sanitize_target_label(&t)),
        retryable: error.retryable,
    }
}

fn sanitize_target_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('-')
        || looks_like_ip_endpoint(trimmed)
        || trimmed.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Defensively scrubs accidental host paths, socket paths, IP addresses, or raw
/// OS error codes from broker error strings before sending over the RPC wire.
fn sanitize_error_message(raw: &str) -> String {
    let without_os_err = match raw.find("(os error") {
        Some(idx) => raw[..idx].trim_end(),
        None => raw,
    };

    let normalized: String = without_os_err
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();

    let mut out_tokens = Vec::new();
    for token in normalized.split_whitespace() {
        let stripped = token.trim_matches(|c: char| {
            matches!(c, '\'' | '"' | '`' | ',' | ';' | '(' | ')' | '[' | ']')
        });
        if looks_like_host_path(stripped) {
            out_tokens.push("[redacted-path]");
        } else if looks_like_ip_endpoint(stripped) {
            out_tokens.push("[redacted-addr]");
        } else {
            out_tokens.push(token);
        }
    }

    let joined = out_tokens.join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return "operation failed".to_string();
    }
    if trimmed.len() <= MAX_ERROR_MESSAGE_LEN {
        trimmed.to_string()
    } else {
        let mut end = MAX_ERROR_MESSAGE_LEN;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

fn looks_like_host_path(token: &str) -> bool {
    const HOST_PREFIXES: &[&str] = &[
        "/Users/",
        "/home/",
        "/root/",
        "/private/",
        "/var/",
        "/tmp/",
        "/etc/",
        "/proc/",
        "/run/",
        "/opt/",
        "/Library/",
        "\\\\",
    ];
    if HOST_PREFIXES.iter().any(|p| token.starts_with(p)) {
        return true;
    }
    if token.ends_with(".sock") || token.ends_with(".token") {
        return true;
    }
    let bytes = token.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn looks_like_ip_endpoint(token: &str) -> bool {
    if token.starts_with("::1") || token.starts_with("[::1]") {
        return true;
    }
    let host_part = token.split(':').next().unwrap_or(token);
    let mut count = 0usize;
    for part in host_part.split('.') {
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead, BufReader as StdBufReader, Write};
    use std::net::TcpStream;

    use crate::tool_policy::{default_fleet_dev_ops, strict_read_only_ops};

    fn test_peer(alias: &str, ops: BTreeSet<MeshOp>) -> RegisteredMeshPeer {
        RegisteredMeshPeer {
            alias: alias.to_string(),
            tenant_id: "tenant-test".to_string(),
            agent_id: format!("agent-{alias}"),
            org: None,
            host_key_sha256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            allowed_users: vec!["meshharbor".to_string()],
            operations: ops,
            default_enabled: true,
            max_session_seconds: 600,
            idle_timeout_seconds: 120,
            max_file_bytes: 10 * 1024 * 1024,
            max_session_transfer_bytes: 50 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        }
    }

    fn test_policy(
        workspace: &Path,
        mode: ToolsMode,
        max_concurrent_ops: usize,
        ops: BTreeSet<MeshOp>,
    ) -> SessionToolPolicy {
        let mut active_peers = BTreeMap::new();
        let peer = test_peer("gpu1", ops);
        active_peers.insert("gpu1".to_string(), peer);
        SessionToolPolicy {
            session_id: "sess-test".to_string(),
            account_key: "acct-test".to_string(),
            mode,
            workspace_root: workspace.to_path_buf(),
            cp_workspace_allowed: true,
            active_peers,
            meshharbor_auto: None,
            effective_tool_ops: if mode == ToolsMode::StrictReadOnly {
                strict_read_only_ops()
            } else {
                default_fleet_dev_ops()
            },
            global_denied_ops: BTreeSet::new(),
            global_denied_peers: Vec::new(),
            denied_local_paths: Vec::new(),
            max_concurrent_ops,
        }
    }

    fn read_frame_tcp(reader: &mut StdBufReader<TcpStream>) -> ToolServerFrame {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read server frame line");
        assert!(n > 0, "expected server frame, got EOF");
        serde_json::from_str(&line).expect("deserialize ToolServerFrame")
    }

    fn send_json_line(stream: &mut TcpStream, value: &impl Serialize) {
        let mut bytes = serde_json::to_vec(value).expect("serialize JSON line");
        bytes.push(b'\n');
        stream.write_all(&bytes).expect("write JSON line");
        stream.flush().expect("flush JSON line");
    }

    #[test]
    fn sanitize_term_enforces_allowlist() {
        assert_eq!(sanitize_term("xterm-256color"), "xterm-256color");
        assert_eq!(sanitize_term("  tmux-256color \n"), "tmux-256color");
        assert_eq!(sanitize_term("vt100"), "vt100");
        assert_eq!(sanitize_term("alacritty"), "alacritty");
        assert_eq!(sanitize_term("kitty"), "kitty");
        assert_eq!(sanitize_term("dumb"), "dumb");
        assert_eq!(sanitize_term("xterm;rm -rf /"), "xterm-256color");
        assert_eq!(sanitize_term(""), "xterm-256color");
    }

    #[test]
    fn sanitize_error_message_scrubs_host_paths_ips_and_os_errors() {
        let raw = "connect failed to /Users/alice/mh.sock at 127.0.0.1:4444 (os error 111)";
        let clean = sanitize_error_message(raw);
        assert!(!clean.contains("/Users/alice"));
        assert!(!clean.contains("mh.sock"));
        assert!(!clean.contains("127.0.0.1"));
        assert!(!clean.contains("os error"));
        assert!(clean.contains("[redacted-path]"));
        assert!(clean.contains("[redacted-addr]"));

        // Target label sanitization rejects IP addresses, paths, dots, and leading dashes.
        assert_eq!(sanitize_target_label("siat63").as_deref(), Some("siat63"));
        assert_eq!(sanitize_target_label("10.20.30.40"), None);
        assert_eq!(sanitize_target_label("127.0.0.1:22"), None);
        assert_eq!(sanitize_target_label("::1"), None);
        assert_eq!(sanitize_target_label("/etc/passwd"), None);
        assert_eq!(sanitize_target_label("-bad"), None);
        assert_eq!(sanitize_target_label(".."), None);
    }

    #[test]
    fn broker_rejects_invalid_auth_token_and_malformed_auth() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("tools.token");
        let policy = test_policy(dir.path(), ToolsMode::FleetDev, 4, default_fleet_dev_ops());
        let mut broker = ToolBrokerHandle::start(
            policy,
            BrokerTransportConfig::LoopbackTcp {
                token_path: token_path.clone(),
            },
        )
        .expect("start tcp broker");

        let port = broker.tcp_port().expect("ephemeral port");
        assert!(broker.tool_token().starts_with("ags-tool-"));
        assert_eq!(broker.tool_token().len(), "ags-tool-".len() + 64);
        assert!(token_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&token_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o400);
        }

        // Wrong token
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        send_json_line(
            &mut stream,
            &ToolAuth {
                token: "ags-tool-wrong".to_string(),
            },
        );
        let mut reader = StdBufReader::new(stream);
        match read_frame_tcp(&mut reader) {
            ToolServerFrame::Error { error } => {
                assert_eq!(error.code, "AUTH_FAILED");
                assert!(!error.message.contains("ags-tool-"));
                assert!(!error.message.contains(&dir.path().display().to_string()));
            }
            other => panic!("expected AUTH_FAILED error frame, got {other:?}"),
        }

        // Malformed auth JSON
        let mut stream2 = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect2");
        stream2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        stream2.write_all(b"not-json\n").expect("write bad auth");
        stream2.flush().expect("flush");
        let mut reader2 = StdBufReader::new(stream2);
        match read_frame_tcp(&mut reader2) {
            ToolServerFrame::Error { error } => assert_eq!(error.code, "AUTH_FAILED"),
            other => panic!("expected AUTH_FAILED on malformed JSON, got {other:?}"),
        }

        broker.shutdown();
        assert!(!token_path.exists());
    }

    #[test]
    fn broker_sanitizes_unregistered_target_errors_and_enforces_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("tools.token");
        let policy = test_policy(
            dir.path(),
            ToolsMode::StrictReadOnly,
            4,
            strict_read_only_ops(),
        );
        let mut broker = ToolBrokerHandle::start(
            policy,
            BrokerTransportConfig::LoopbackTcp {
                token_path: token_path.clone(),
            },
        )
        .expect("start tcp broker");

        let port = broker.tcp_port().expect("port");
        let token = broker.tool_token().to_string();

        // Unregistered target carrying sensitive-looking string must not be echoed or leak peers.
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        send_json_line(&mut stream, &ToolAuth { token: token.clone() });
        send_json_line(
            &mut stream,
            &ToolRequest::MeshDescribe {
                target: "evil-/root/.ssh-10.20.30.40".to_string(),
            },
        );
        let mut reader = StdBufReader::new(stream);
        match read_frame_tcp(&mut reader) {
            ToolServerFrame::Error { error } => {
                assert_eq!(error.code, "TARGET_NOT_ALLOWED");
                assert!(error.target.is_none());
                assert!(!error.message.contains("/root"));
                assert!(!error.message.contains("10.20.30.40"));
                assert!(!error.message.contains("gpu1"));
            }
            other => panic!("expected TARGET_NOT_ALLOWED, got {other:?}"),
        }

        // StrictReadOnly must reject SshExec on registered peer.
        let mut stream2 = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect2");
        stream2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        send_json_line(&mut stream2, &ToolAuth { token });
        send_json_line(
            &mut stream2,
            &ToolRequest::MeshSshExec {
                target: "gpu1".to_string(),
                user: None,
                command: "id".to_string(),
                timeout_secs: None,
            },
        );
        let mut reader2 = StdBufReader::new(stream2);
        match read_frame_tcp(&mut reader2) {
            ToolServerFrame::Error { error } => {
                assert!(!error.code.is_empty());
                assert!(!error.message.contains(&dir.path().display().to_string()));
            }
            other => panic!("expected policy denial for SshExec, got {other:?}"),
        }

        broker.shutdown();
    }

    #[test]
    fn broker_enforces_concurrency_limit_and_releases_permits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("tools.token");
        let policy = test_policy(dir.path(), ToolsMode::FleetDev, 1, default_fleet_dev_ops());
        let mut broker = ToolBrokerHandle::start(
            policy,
            BrokerTransportConfig::LoopbackTcp {
                token_path: token_path.clone(),
            },
        )
        .expect("start tcp broker");

        let port = broker.tcp_port().expect("port");
        let token = broker.tool_token().to_string();

        // Client 1 authenticates and holds the single permit open while waiting to send request.
        let mut holder = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect holder");
        send_json_line(
            &mut holder,
            &ToolAuth {
                token: token.clone(),
            },
        );
        thread::sleep(Duration::from_millis(80));

        // Client 2 must immediately receive CONCURRENCY_LIMIT (retryable: true).
        let mut challenger =
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect challenger");
        challenger
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        send_json_line(
            &mut challenger,
            &ToolAuth {
                token: token.clone(),
            },
        );
        let mut reader = StdBufReader::new(challenger);
        match read_frame_tcp(&mut reader) {
            ToolServerFrame::Error { error } => {
                assert_eq!(error.code, "CONCURRENCY_LIMIT");
                assert!(error.retryable);
            }
            other => panic!("expected CONCURRENCY_LIMIT, got {other:?}"),
        }

        // Release holder and verify next client succeeds in reaching request dispatch.
        drop(holder);
        thread::sleep(Duration::from_millis(80));

        let mut next_client =
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect next");
        next_client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        send_json_line(&mut next_client, &ToolAuth { token });
        send_json_line(
            &mut next_client,
            &ToolRequest::MeshDescribe {
                target: "unknown-peer".to_string(),
            },
        );
        let mut next_reader = StdBufReader::new(next_client);
        match read_frame_tcp(&mut next_reader) {
            ToolServerFrame::Error { error } => {
                assert_eq!(error.code, "TARGET_NOT_ALLOWED");
            }
            other => panic!("expected TARGET_NOT_ALLOWED after permit release, got {other:?}"),
        }

        broker.shutdown();
    }

    #[test]
    fn broker_revocation_cancels_inflight_and_future_connections() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("tools.token");
        let policy = test_policy(dir.path(), ToolsMode::FleetDev, 4, default_fleet_dev_ops());
        let mut broker = ToolBrokerHandle::start(
            policy,
            BrokerTransportConfig::LoopbackTcp {
                token_path: token_path.clone(),
            },
        )
        .expect("start tcp broker");

        let port = broker.tcp_port().expect("port");
        let token = broker.tool_token().to_string();

        // Client 1 authenticates and stays in-flight awaiting request phase.
        let mut inflight = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        inflight
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        send_json_line(
            &mut inflight,
            &ToolAuth {
                token: token.clone(),
            },
        );
        thread::sleep(Duration::from_millis(80));

        // Revoke session: in-flight client must promptly get SESSION_REVOKED.
        broker.revoke();

        let mut inflight_reader = StdBufReader::new(inflight);
        match read_frame_tcp(&mut inflight_reader) {
            ToolServerFrame::Error { error } => {
                assert_eq!(error.code, "SESSION_REVOKED");
                assert!(!error.retryable);
            }
            other => panic!("expected SESSION_REVOKED for in-flight client, got {other:?}"),
        }

        // Subsequent connections must also be immediately rejected with SESSION_REVOKED.
        let mut after = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect after");
        after
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        send_json_line(&mut after, &ToolAuth { token });
        let mut after_reader = StdBufReader::new(after);
        match read_frame_tcp(&mut after_reader) {
            ToolServerFrame::Error { error } => assert_eq!(error.code, "SESSION_REVOKED"),
            other => panic!("expected SESSION_REVOKED for post-revoke client, got {other:?}"),
        }

        broker.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn broker_unix_socket_binds_with_0600_and_cleans_up_on_shutdown() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("tools.sock");
        let token_path = dir.path().join("tools.token");
        let policy = test_policy(dir.path(), ToolsMode::FleetDev, 2, default_fleet_dev_ops());
        let mut broker = ToolBrokerHandle::start(
            policy,
            BrokerTransportConfig::UnixSocket {
                sock_path: sock_path.clone(),
                token_path: token_path.clone(),
            },
        )
        .expect("start unix broker");

        assert_eq!(broker.unix_sock_path(), Some(sock_path.as_path()));
        assert_eq!(broker.tcp_port(), None);
        let sock_mode = fs::metadata(&sock_path).expect("sock meta").permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        let mut stream = UnixStream::connect(&sock_path).expect("connect unix");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let auth_line = serde_json::to_string(&ToolAuth {
            token: broker.tool_token().to_string(),
        })
        .expect("ser auth");
        let req_line = serde_json::to_string(&ToolRequest::MeshDescribe {
            target: "missing".to_string(),
        })
        .expect("ser req");
        stream
            .write_all(format!("{auth_line}\n{req_line}\n").as_bytes())
            .expect("write");
        stream.flush().expect("flush");

        let mut reader = StdBufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read");
        let frame: ToolServerFrame = serde_json::from_str(&line).expect("parse");
        match frame {
            ToolServerFrame::Error { error } => assert_eq!(error.code, "TARGET_NOT_ALLOWED"),
            other => panic!("expected TARGET_NOT_ALLOWED over unix socket, got {other:?}"),
        }

        broker.shutdown();
        assert!(!sock_path.exists());
        assert!(!token_path.exists());
    }

    #[test]
    fn broker_auto_discover_rejects_denied_ops_and_denied_peers_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = dir.path().join("tools.token");
        let mut allowed_ops = default_fleet_dev_ops();
        allowed_ops.remove(&MeshOp::CpUpload);
        allowed_ops.remove(&MeshOp::Status);
        let policy = SessionToolPolicy {
            session_id: "sess-auto".to_string(),
            account_key: "acct-auto".to_string(),
            mode: ToolsMode::FleetDev,
            workspace_root: dir.path().to_path_buf(),
            cp_workspace_allowed: true,
            active_peers: BTreeMap::new(),
            meshharbor_auto: Some(crate::tool_policy::AutoDiscoverMeshPolicy {
                operations: allowed_ops.clone(),
                allowed_peers: Vec::new(),
                cli_allow_peers: Vec::new(),
                denied_peers: vec!["home-router".to_string()],
                allowed_users: Vec::new(),
                max_session_seconds: 600,
                idle_timeout_seconds: 120,
                max_file_bytes: 1024 * 1024,
                max_session_transfer_bytes: 4 * 1024 * 1024,
                remote_path_prefixes: Vec::new(),
            }),
            effective_tool_ops: allowed_ops,
            global_denied_ops: BTreeSet::from([MeshOp::CpUpload, MeshOp::Status]),
            global_denied_peers: vec!["home-router".to_string()],
            denied_local_paths: Vec::new(),
            max_concurrent_ops: 4,
        };

        let mut broker = ToolBrokerHandle::start(
            policy,
            BrokerTransportConfig::LoopbackTcp {
                token_path: token_path.clone(),
            },
        )
        .expect("start tcp broker");

        let port = broker.tcp_port().expect("port");
        let token = broker.tool_token().to_string();

        // 1) Denied global op `status` rejected immediately without touching LocalAPI.
        let mut s1 = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect1");
        s1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        send_json_line(&mut s1, &ToolAuth { token: token.clone() });
        send_json_line(&mut s1, &ToolRequest::MeshStatus);
        let mut r1 = StdBufReader::new(s1);
        match read_frame_tcp(&mut r1) {
            ToolServerFrame::Error { error } => assert_eq!(error.code, "POLICY_DENIED"),
            other => panic!("expected POLICY_DENIED for denied status op, got {other:?}"),
        }

        // 2) Denied op `cp_upload` rejected fail-closed with OPERATION_DENIED.
        let mut s2 = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect2");
        s2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        send_json_line(&mut s2, &ToolAuth { token: token.clone() });
        send_json_line(
            &mut s2,
            &ToolRequest::MeshCpUpload {
                target: "siat63".to_string(),
                user: None,
                local_path: "a.txt".to_string(),
                remote_path: "/tmp/a.txt".to_string(),
                overwrite: false,
            },
        );
        let mut r2 = StdBufReader::new(s2);
        match read_frame_tcp(&mut r2) {
            ToolServerFrame::Error { error } => assert_eq!(error.code, "OPERATION_DENIED"),
            other => panic!("expected OPERATION_DENIED for denied cp_upload, got {other:?}"),
        }

        // 3) Denied peer `home-router` rejected fail-closed with TARGET_NOT_ALLOWED.
        let mut s3 = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect3");
        s3.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        send_json_line(&mut s3, &ToolAuth { token });
        send_json_line(
            &mut s3,
            &ToolRequest::MeshDescribe {
                target: "home-router".to_string(),
            },
        );
        let mut r3 = StdBufReader::new(s3);
        match read_frame_tcp(&mut r3) {
            ToolServerFrame::Error { error } => assert_eq!(error.code, "TARGET_NOT_ALLOWED"),
            other => panic!("expected TARGET_NOT_ALLOWED for denied peer, got {other:?}"),
        }

        broker.shutdown();
    }
}
