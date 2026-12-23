//! Unified cross-platform background session supervisor (`berth __daemon`).
//!
//! Guarantees that exiting or abruptly killing `bh` (`SIGKILL`, `SIGHUP`, terminal close,
//! panic, OOM) NEVER leaves behind orphaned agent subtrees (`codex app-server`, MCP servers,
//! `bwrap`, `sandbox-exec`, proxy helpers) or unreleased Berth Central leases, and NEVER
//! mutates host global proxy settings, `scutil`/`networksetup`, `/etc/resolv.conf`, or
//! firewall rules.
//!
//! Architecture:
//! - Auto-started lazily and transparently by `connect_or_spawn()` via detached
//!   `<bh_exe> __daemon --state-dir <state_dir> --idle-grace-secs 60` (zero systemd/launchd).
//! - Single-instance per `state_dir` enforced via non-blocking exclusive `rustix::fs::flock`
//!   on `<state_dir>/daemon.pid`, listening on private `0600` UDS `<state_dir>/daemon.sock`
//!   inside a `0700` `state_dir`.
//! - Each active `bh` session holds one persistent UDS connection open to a lightweight
//!   monitor thread in the daemon. The kernel immediately delivers EOF if `bh` dies for ANY
//!   reason, triggering immediate process-group teardown (`SIGTERM` -> 300ms -> `SIGKILL`),
//!   in-RAM Berth Central lease release, and ephemeral path cleanup.
//! - Automatically exits with code 0 after `idle_grace_secs` (default 60s) of zero active
//!   sessions.

#[cfg(unix)]
use std::collections::{BTreeMap, HashMap};
use std::fmt;
#[cfg(unix)]
use std::fs::{self, DirBuilder, OpenOptions};
#[cfg(unix)]
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::berth::BerthError;
#[cfg(unix)]
use crate::berth::{
    BERTH_CONFIG_SCHEMA, BerthConfig, BerthPaths, IsolationMode, release_lease_with_token,
};

/// Socket filename under `state_dir` (v2 protocol for Route A — avoids colliding with pre-v2.7 daemons).
pub const DAEMON_SOCK_NAME: &str = "daemon-v2.sock";

/// PID + `flock` lock filename under `state_dir`.
pub const DAEMON_PID_NAME: &str = "daemon-v2.pid";

/// Default idle auto-exit timeout in seconds.
pub const DEFAULT_IDLE_GRACE_SECS: u64 = 60;

/// Maximum newline-delimited JSON protocol frame length (64 KiB).
pub const MAX_PROTOCOL_LINE_BYTES: usize = 64 * 1024;

#[cfg(unix)]
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const SERVER_INITIAL_READ_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const SESSION_MONITOR_POLL_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(unix)]
const ACCEPT_LOOP_POLL_INTERVAL: Duration = Duration::from_millis(25);
#[cfg(unix)]
const WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(200);
#[cfg(unix)]
const SPAWN_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const PGID_KILL_GRACE: Duration = Duration::from_millis(300);
#[cfg(unix)]
const LEASE_RELEASE_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Returns `<state_dir>/daemon.sock`.
pub fn daemon_socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DAEMON_SOCK_NAME)
}

/// Returns `<state_dir>/daemon.pid`.
pub fn daemon_pid_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DAEMON_PID_NAME)
}

/// Session registration payload sent by `bh` to `berth __daemon`.
///
/// `bearer_token` is held strictly in daemon RAM for emergency crash-teardown lease release;
/// it is redacted in `Debug` output, never logged, never persisted to disk, and never exposed
/// in [`DaemonStatus`] or [`ActiveSessionSummary`].
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionRegistration {
    pub session_id: String,
    pub berth_pid: u32,
    #[serde(default)]
    pub child_pgid: Option<i32>,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub central_base_url: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub cleanup_paths: Vec<PathBuf>,
}

impl fmt::Debug for SessionRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRegistration")
            .field("session_id", &self.session_id)
            .field("berth_pid", &self.berth_pid)
            .field("child_pgid", &self.child_pgid)
            .field("lease_id", &self.lease_id)
            .field("central_base_url", &self.central_base_url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("cleanup_paths", &self.cleanup_paths)
            .finish()
    }
}

/// Redacted public summary of a monitored active session (never includes bearer tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSessionSummary {
    pub session_id: String,
    pub berth_pid: u32,
    pub child_pgid: Option<i32>,
    pub lease_id: Option<String>,
    pub lease_released: bool,
    pub registered_at_unix: u64,
}

/// Live status snapshot returned by `Status` / [`query_daemon_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub started_at_unix: u64,
    pub uptime_secs: u64,
    pub active_sessions: Vec<ActiveSessionSummary>,
    pub cleaned_orphans: u64,
    pub cleaned_leases: u64,
}

#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DaemonRequest {
    RegisterSession(SessionRegistration),
    UpdateChildPgid {
        session_id: String,
        child_pgid: i32,
    },
    RegisterCleanupPaths {
        session_id: String,
        cleanup_paths: Vec<PathBuf>,
    },
    MarkLeaseReleased {
        session_id: String,
    },
    SessionEnd {
        session_id: String,
    },
    Status,
    Stop {
        force: bool,
    },
}

#[cfg(unix)]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum DaemonResponse {
    RegisterAck {
        session_id: String,
    },
    Ack,
    Status(DaemonStatus),
    StopAck {
        stopped: bool,
        #[serde(default)]
        reason: Option<String>,
    },
    Error {
        message: String,
    },
}

/// Client handle to a running `berth __daemon` instance.
#[cfg(unix)]
pub struct DaemonClient {
    socket_path: PathBuf,
    initial_stream: Mutex<Option<UnixStream>>,
}

#[cfg(unix)]
impl fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonClient")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
impl DaemonClient {
    /// Connects to an already-running daemon at `<state_dir>/daemon.sock`.
    pub fn connect(state_dir: &Path) -> Result<Self, BerthError> {
        let socket_path = daemon_socket_path(state_dir);
        let stream = UnixStream::connect(&socket_path).map_err(|e| {
            BerthError::Transport(format!(
                "connect to berth daemon socket {}: {e}",
                socket_path.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
        Ok(Self {
            socket_path,
            initial_stream: Mutex::new(Some(stream)),
        })
    }

    fn take_or_connect(&self) -> Result<UnixStream, BerthError> {
        if let Ok(mut guard) = self.initial_stream.lock()
            && let Some(stream) = guard.take()
        {
            return Ok(stream);
        }
        let stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            BerthError::Transport(format!(
                "connect to berth daemon socket {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
        Ok(stream)
    }

    /// Registers a monitored session and holds its persistent UDS stream inside
    /// [`DaemonSessionHandle`]. Dropping the returned handle without calling
    /// [`DaemonSessionHandle::finish_cleanly`] triggers immediate crash-teardown in the daemon.
    pub fn register_session(
        &self,
        reg: SessionRegistration,
    ) -> Result<DaemonSessionHandle, BerthError> {
        let mut write_stream = self.take_or_connect()?;
        let read_stream = write_stream
            .try_clone()
            .map_err(|e| BerthError::Io(format!("clone daemon stream: {e}")))?;
        let mut reader = BufReader::new(read_stream);

        let expected_id = reg.session_id.clone();
        write_json_line(&mut write_stream, &DaemonRequest::RegisterSession(reg))?;

        match read_json_line::<DaemonResponse>(&mut reader)? {
            Some(DaemonResponse::RegisterAck { session_id }) => Ok(DaemonSessionHandle {
                write_stream: Some(write_stream),
                reader: Some(reader),
                session_id: if session_id.is_empty() {
                    expected_id
                } else {
                    session_id
                },
                finished: false,
            }),
            Some(DaemonResponse::Error { message }) => Err(BerthError::Transport(format!(
                "daemon rejected session registration: {message}"
            ))),
            Some(other) => Err(BerthError::Transport(format!(
                "unexpected daemon response to RegisterSession: {other:?}"
            ))),
            None => Err(BerthError::Transport(
                "daemon closed connection before RegisterAck".into(),
            )),
        }
    }

    /// Queries the daemon's current status snapshot.
    pub fn status(&self) -> Result<DaemonStatus, BerthError> {
        let mut write_stream = self.take_or_connect()?;
        let read_stream = write_stream
            .try_clone()
            .map_err(|e| BerthError::Io(format!("clone daemon stream: {e}")))?;
        let mut reader = BufReader::new(read_stream);

        write_json_line(&mut write_stream, &DaemonRequest::Status)?;
        match read_json_line::<DaemonResponse>(&mut reader)? {
            Some(DaemonResponse::Status(status)) => Ok(status),
            Some(DaemonResponse::Error { message }) => Err(BerthError::Transport(format!(
                "daemon status error: {message}"
            ))),
            Some(other) => Err(BerthError::Transport(format!(
                "unexpected daemon response to Status: {other:?}"
            ))),
            None => Err(BerthError::Transport(
                "daemon closed connection before Status reply".into(),
            )),
        }
    }

    /// Requests the daemon to stop cleanly. Returns `Ok(true)` if stopping, `Ok(false)` if
    /// refused because active sessions remain and `force == false`.
    pub fn stop(&self, force: bool) -> Result<bool, BerthError> {
        self.stop_with_reason(force).map(|(stopped, _)| stopped)
    }

    /// Requests the daemon to stop cleanly and returns `(stopped, reason)`.
    pub fn stop_with_reason(&self, force: bool) -> Result<(bool, Option<String>), BerthError> {
        let mut write_stream = self.take_or_connect()?;
        let read_stream = write_stream
            .try_clone()
            .map_err(|e| BerthError::Io(format!("clone daemon stream: {e}")))?;
        let mut reader = BufReader::new(read_stream);

        write_json_line(&mut write_stream, &DaemonRequest::Stop { force })?;
        match read_json_line::<DaemonResponse>(&mut reader)? {
            Some(DaemonResponse::StopAck { stopped, reason }) => Ok((stopped, reason)),
            Some(DaemonResponse::Error { message }) => Err(BerthError::Transport(format!(
                "daemon stop error: {message}"
            ))),
            Some(other) => Err(BerthError::Transport(format!(
                "unexpected daemon response to Stop: {other:?}"
            ))),
            None => Err(BerthError::Transport(
                "daemon closed connection before StopAck".into(),
            )),
        }
    }
}

/// Persistent supervision lease held by an active `bh` invocation.
///
/// While this handle lives, the underlying UDS connection stays open. If the process crashes,
/// receives `SIGKILL`, or unwinds without calling [`Self::end_session`] / [`Self::finish_cleanly`],
/// the closed UDS stream immediately triggers process-group cleanup, lease release, and ephemeral
/// path removal in `berth __daemon`.
#[cfg(unix)]
pub struct DaemonSessionHandle {
    write_stream: Option<UnixStream>,
    reader: Option<BufReader<UnixStream>>,
    session_id: String,
    finished: bool,
}

#[cfg(unix)]
impl fmt::Debug for DaemonSessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonSessionHandle")
            .field("session_id", &self.session_id)
            .field("finished", &self.finished)
            .finish()
    }
}

#[cfg(unix)]
impl DaemonSessionHandle {
    /// Returns the registered session ID.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Reports the spawned child process group ID to the daemon immediately after spawn.
    pub fn update_child_pgid(&mut self, child_pgid: i32) -> Result<(), BerthError> {
        self.send_and_expect_ack(&DaemonRequest::UpdateChildPgid {
            session_id: self.session_id.clone(),
            child_pgid,
        })
    }

    /// Registers additional ephemeral cleanup paths (e.g. bridge socket directories, temp files)
    /// so even an abrupt `SIGKILL` of `bh` cleans them up on session teardown.
    pub fn register_cleanup_paths(
        &mut self,
        cleanup_paths: Vec<PathBuf>,
    ) -> Result<(), BerthError> {
        self.send_and_expect_ack(&DaemonRequest::RegisterCleanupPaths {
            session_id: self.session_id.clone(),
            cleanup_paths,
        })
    }

    /// Marks the session's Berth Central lease as already released so the daemon drops its
    /// in-RAM bearer token immediately and will not duplicate the release call on teardown.
    pub fn mark_lease_released(&mut self) -> Result<(), BerthError> {
        self.send_and_expect_ack(&DaemonRequest::MarkLeaseReleased {
            session_id: self.session_id.clone(),
        })
    }

    /// Signals a clean session exit (`SessionEnd`), waits for daemon `Ack`, and closes the stream.
    pub fn end_session(self) -> Result<(), BerthError> {
        self.finish_cleanly()
    }

    /// Signals a clean session exit (`SessionEnd`), waits for daemon `Ack`, and closes the stream.
    pub fn finish_cleanly(mut self) -> Result<(), BerthError> {
        if self.finished {
            return Ok(());
        }
        let res = self.send_and_expect_ack(&DaemonRequest::SessionEnd {
            session_id: self.session_id.clone(),
        });
        self.finished = true;
        if let Some(stream) = self.write_stream.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        self.reader.take();
        res
    }

    fn send_and_expect_ack(&mut self, req: &DaemonRequest) -> Result<(), BerthError> {
        if self.finished {
            return Err(BerthError::Transport(
                "daemon session handle is already finished".into(),
            ));
        }
        let stream = self.write_stream.as_mut().ok_or_else(|| {
            BerthError::Transport("daemon session stream is already closed".into())
        })?;
        let reader = self.reader.as_mut().ok_or_else(|| {
            BerthError::Transport("daemon session reader is already closed".into())
        })?;
        write_json_line(stream, req)?;
        match read_json_line::<DaemonResponse>(reader)? {
            Some(DaemonResponse::Ack) => Ok(()),
            Some(DaemonResponse::Error { message }) => {
                Err(BerthError::Transport(format!("daemon error: {message}")))
            }
            Some(other) => Err(BerthError::Transport(format!(
                "unexpected daemon response: {other:?}"
            ))),
            None => Err(BerthError::Transport(
                "daemon closed session connection unexpectedly".into(),
            )),
        }
    }
}

#[cfg(unix)]
impl Drop for DaemonSessionHandle {
    fn drop(&mut self) {
        if let Some(stream) = self.write_stream.take() {
            // Shut down both halves immediately so if `!self.finished` (panic/early-return/drop),
            // the daemon monitor thread observes EOF without delay and runs crash teardown.
            let _ = stream.shutdown(Shutdown::Both);
        }
        self.reader.take();
    }
}

/// Connects to an existing `berth __daemon` for `state_dir`, or transparently spawns a detached
/// daemon process (`<bh_exe> __daemon --state-dir <state_dir> --idle-grace-secs 60`) and waits
/// until its UDS listener is ready.
#[cfg(unix)]
pub fn connect_or_spawn(state_dir: &Path, bh_exe: &Path) -> Result<DaemonClient, BerthError> {
    if let Ok(client) = DaemonClient::connect(state_dir) {
        return Ok(client);
    }

    ensure_private_dir_0700(state_dir)?;

    let mut cmd = Command::new(bh_exe);
    cmd.arg("__daemon")
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--idle-grace-secs")
        .arg(DEFAULT_IDLE_GRACE_SECS.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(state_dir)
        // Detach into its own process group (100% safe Rust via `CommandExt::process_group`)
        // so terminal signals (`SIGINT`/`SIGHUP`) sent to `bh` never kill the supervisor daemon!
        .process_group(0);

    let _child = cmd.spawn().map_err(|e| {
        BerthError::Io(format!(
            "spawn berth __daemon ({}): {e}",
            bh_exe.display()
        ))
    })?;

    let deadline = Instant::now() + SPAWN_CONNECT_TIMEOUT;
    let mut backoff = Duration::from_millis(10);
    let mut last_err: Option<BerthError> = None;

    while Instant::now() < deadline {
        match DaemonClient::connect(state_dir) {
            Ok(client) => return Ok(client),
            Err(err) => {
                last_err = Some(err);
                thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(50));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        BerthError::Transport(format!(
            "timed out waiting for berth __daemon socket at {}",
            daemon_socket_path(state_dir).display()
        ))
    }))
}

/// Queries status from a running `berth __daemon` at `state_dir`.
pub fn query_daemon_status(state_dir: &Path) -> Result<DaemonStatus, BerthError> {
    let client = DaemonClient::connect(state_dir)?;
    client.status()
}

/// Stops a running `berth __daemon` at `state_dir`.
///
/// Returns `Ok(true)` if the daemon accepted shutdown, or `Ok(false)` if active sessions remain
/// and `force` is `false`.
pub fn stop_daemon(state_dir: &Path, force: bool) -> Result<bool, BerthError> {
    stop_daemon_with_reason(state_dir, force).map(|(stopped, _)| stopped)
}

/// Stops a running `berth __daemon` at `state_dir` and returns `(stopped, reason)`.
pub fn stop_daemon_with_reason(
    state_dir: &Path,
    force: bool,
) -> Result<(bool, Option<String>), BerthError> {
    let client = DaemonClient::connect(state_dir)?;
    client.stop_with_reason(force)
}

/// Raises the soft `RLIMIT_NOFILE` limit toward `target` (clamped by the hard limit),
/// returning the resulting soft limit.
#[cfg(unix)]
fn raise_nofile_soft_limit(target: u64) -> u64 {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let rlim = getrlimit(Resource::Nofile);
    let Some(cur) = rlim.current else {
        return u64::MAX;
    };
    let desired = match rlim.maximum {
        Some(hard) => target.min(hard),
        None => target,
    };
    if desired <= cur {
        return cur;
    }

    let updated = Rlimit {
        current: Some(desired),
        maximum: rlim.maximum,
    };
    if setrlimit(Resource::Nofile, updated).is_ok() {
        return getrlimit(Resource::Nofile).current.unwrap_or(desired);
    }

    #[cfg(target_os = "macos")]
    {
        // macOS can reject `setrlimit(RLIMIT_NOFILE)` above `OPEN_MAX` (10240)
        // when the hard limit is `RLIM_INFINITY`.
        const MACOS_OPEN_MAX_FALLBACK: u64 = 10_240;
        let fallback = desired.min(MACOS_OPEN_MAX_FALLBACK);
        if fallback > cur {
            let fb = Rlimit {
                current: Some(fallback),
                maximum: rlim.maximum,
            };
            if setrlimit(Resource::Nofile, fb).is_ok() {
                return getrlimit(Resource::Nofile).current.unwrap_or(fallback);
            }
        }
    }

    cur
}

/// Entrypoint for `berth __daemon --state-dir <state_dir> --idle-grace-secs <secs>`.
///
/// Enforces single-instance locking via `flock` on `<state_dir>/daemon.pid`, listens on
/// `<state_dir>/daemon.sock` (mode `0600`), monitors active sessions, cleans orphans and
/// leases on abrupt disconnect, and exits cleanly after `idle_grace_secs` of inactivity
/// or upon `SIGTERM`/`SIGINT`/`Stop`.
#[cfg(unix)]
pub fn run_daemon_main(state_dir: PathBuf, idle_grace_secs: u64) -> anyhow::Result<()> {
    let _ = raise_nofile_soft_limit(16384);

    let shutdown = Arc::new(AtomicBool::new(false));
    let _sigterm =
        signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))
            .ok()
            .map(SigIdGuard);
    let _sigint = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))
        .ok()
        .map(SigIdGuard);

    run_daemon_server(state_dir, idle_grace_secs, shutdown, None)
}

#[cfg(not(unix))]
fn unix_daemon_unavailable() -> BerthError {
    BerthError::StrictIsolationUnavailable(
        "berth background supervisor daemon requires Unix domain sockets and POSIX process groups (Linux/WSL or macOS)"
            .into(),
    )
}

/// Client handle stub for non-Unix hosts where the UDS supervisor daemon is unavailable.
#[cfg(not(unix))]
#[derive(Debug)]
pub struct DaemonClient {
    _private: (),
}

#[cfg(not(unix))]
impl DaemonClient {
    /// Connects to an already-running daemon at `<state_dir>/daemon.sock`.
    pub fn connect(state_dir: &Path) -> Result<Self, BerthError> {
        let _ = state_dir;
        Err(unix_daemon_unavailable())
    }

    /// Registers a monitored session.
    pub fn register_session(
        &self,
        reg: SessionRegistration,
    ) -> Result<DaemonSessionHandle, BerthError> {
        let _ = reg;
        Err(unix_daemon_unavailable())
    }

    /// Queries the daemon's current status snapshot.
    pub fn status(&self) -> Result<DaemonStatus, BerthError> {
        Err(unix_daemon_unavailable())
    }

    /// Requests the daemon to stop cleanly.
    pub fn stop(&self, force: bool) -> Result<bool, BerthError> {
        let _ = force;
        Err(unix_daemon_unavailable())
    }

    /// Requests the daemon to stop cleanly and returns `(stopped, reason)`.
    pub fn stop_with_reason(&self, force: bool) -> Result<(bool, Option<String>), BerthError> {
        let _ = force;
        Err(unix_daemon_unavailable())
    }
}

/// Persistent supervision lease stub for non-Unix hosts.
#[cfg(not(unix))]
#[derive(Debug)]
pub struct DaemonSessionHandle {
    session_id: String,
}

#[cfg(not(unix))]
impl DaemonSessionHandle {
    /// Returns the registered session ID.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Reports the spawned child process group ID to the daemon immediately after spawn.
    pub fn update_child_pgid(&mut self, child_pgid: i32) -> Result<(), BerthError> {
        let _ = child_pgid;
        Err(unix_daemon_unavailable())
    }

    /// Registers additional ephemeral cleanup paths.
    pub fn register_cleanup_paths(
        &mut self,
        cleanup_paths: Vec<PathBuf>,
    ) -> Result<(), BerthError> {
        let _ = cleanup_paths;
        Err(unix_daemon_unavailable())
    }

    /// Marks the session's Berth Central lease as already released.
    pub fn mark_lease_released(&mut self) -> Result<(), BerthError> {
        Err(unix_daemon_unavailable())
    }

    /// Signals a clean session exit.
    pub fn end_session(self) -> Result<(), BerthError> {
        self.finish_cleanly()
    }

    /// Signals a clean session exit.
    pub fn finish_cleanly(self) -> Result<(), BerthError> {
        Ok(())
    }
}

/// Non-Unix stub for `connect_or_spawn`.
#[cfg(not(unix))]
pub fn connect_or_spawn(state_dir: &Path, bh_exe: &Path) -> Result<DaemonClient, BerthError> {
    let _ = (state_dir, bh_exe);
    Err(unix_daemon_unavailable())
}

/// Non-Unix stub for `run_daemon_main`.
#[cfg(not(unix))]
pub fn run_daemon_main(state_dir: PathBuf, idle_grace_secs: u64) -> anyhow::Result<()> {
    let _ = (state_dir, idle_grace_secs);
    Err(unix_daemon_unavailable().into())
}

#[cfg(unix)]
struct SigIdGuard(signal_hook::SigId);

#[cfg(unix)]
impl Drop for SigIdGuard {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.0);
    }
}

#[cfg(unix)]
struct MonitoredSession {
    session_id: String,
    berth_pid: u32,
    child_pgid: Option<i32>,
    lease_id: Option<String>,
    central_base_url: Option<String>,
    bearer_token: Option<String>,
    lease_released: bool,
    cleanup_paths: Vec<PathBuf>,
    registered_at_unix: u64,
}

#[cfg(unix)]
impl MonitoredSession {
    fn summary(&self) -> ActiveSessionSummary {
        ActiveSessionSummary {
            session_id: self.session_id.clone(),
            berth_pid: self.berth_pid,
            child_pgid: self.child_pgid,
            lease_id: self.lease_id.clone(),
            lease_released: self.lease_released,
            registered_at_unix: self.registered_at_unix,
        }
    }
}

#[cfg(unix)]
struct DaemonState {
    pid: u32,
    daemon_pgid: i32,
    started_at: Instant,
    started_at_unix: u64,
    sessions: Mutex<HashMap<String, MonitoredSession>>,
    last_active_at: Mutex<Instant>,
    pending_lease_releases: Mutex<Vec<thread::JoinHandle<()>>>,
    cleaned_orphans: AtomicU64,
    cleaned_leases: AtomicU64,
    shutdown: Arc<AtomicBool>,
}

#[cfg(unix)]
impl DaemonState {
    fn snapshot_status(&self) -> DaemonStatus {
        let mut active_sessions: Vec<ActiveSessionSummary> = self
            .sessions
            .lock()
            .map(|guard| guard.values().map(MonitoredSession::summary).collect())
            .unwrap_or_default();
        active_sessions.sort_by(|a, b| a.session_id.cmp(&b.session_id));

        DaemonStatus {
            pid: self.pid,
            started_at_unix: self.started_at_unix,
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_sessions,
            cleaned_orphans: self.cleaned_orphans.load(Ordering::Acquire),
            cleaned_leases: self.cleaned_leases.load(Ordering::Acquire),
        }
    }

    fn touch_activity(&self) {
        if let Ok(mut guard) = self.last_active_at.lock() {
            *guard = Instant::now();
        }
    }
}

/// Core daemon server loop, also usable directly by in-process integration tests with a
/// readiness channel and isolated `shutdown` flag.
#[cfg(unix)]
fn run_daemon_server(
    state_dir: PathBuf,
    idle_grace_secs: u64,
    shutdown: Arc<AtomicBool>,
    ready_tx: Option<mpsc::Sender<()>>,
) -> anyhow::Result<()> {
    let _ = raise_nofile_soft_limit(16384);

    ensure_private_dir_0700(&state_dir)
        .map_err(|e| anyhow::anyhow!("prepare daemon state dir {}: {e}", state_dir.display()))?;

    // Acquire non-blocking exclusive flock on `<state_dir>/daemon.pid` so strictly ONE daemon
    // runs per `state_dir`. Keep `lock_file` open for the daemon's entire lifetime!
    let pid_path = daemon_pid_path(&state_dir);
    let mut lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&pid_path)?;
    let _ = fs::set_permissions(&pid_path, fs::Permissions::from_mode(0o600));

    match rustix::fs::flock(
        &lock_file,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    ) {
        Ok(()) => {}
        #[allow(unreachable_patterns)]
        Err(rustix::io::Errno::AGAIN | rustix::io::Errno::WOULDBLOCK) => {
            // Another live daemon instance already owns this `state_dir`. Exit cleanly.
            return Ok(());
        }
        Err(err) => {
            return Err(anyhow::anyhow!(
                "acquire flock on {}: {err}",
                pid_path.display()
            ));
        }
    }

    let pid = std::process::id();
    lock_file.set_len(0)?;
    lock_file.seek(SeekFrom::Start(0))?;
    writeln!(lock_file, "{pid}")?;
    lock_file.flush()?;

    // Safe to remove any stale socket file now that we exclusively hold the PID flock.
    let sock_path = daemon_socket_path(&state_dir);
    match fs::remove_file(&sock_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow::anyhow!(
                "remove stale daemon socket {}: {e}",
                sock_path.display()
            ));
        }
    }

    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| anyhow::anyhow!("bind daemon socket {}: {e}", sock_path.display()))?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let state = Arc::new(DaemonState {
        pid,
        daemon_pgid: rustix::process::getpgrp().as_raw_pid(),
        started_at: Instant::now(),
        started_at_unix: now_unix,
        sessions: Mutex::new(HashMap::new()),
        last_active_at: Mutex::new(Instant::now()),
        pending_lease_releases: Mutex::new(Vec::new()),
        cleaned_orphans: AtomicU64::new(0),
        cleaned_leases: AtomicU64::new(0),
        shutdown: Arc::clone(&shutdown),
    });

    // Background idle watchdog: shuts down cleanly once `active_sessions == 0` continuously
    // for `idle_grace_secs`.
    let watchdog_state = Arc::clone(&state);
    let idle_grace = Duration::from_secs(idle_grace_secs);
    let watchdog_handle = thread::Builder::new()
        .name("berth-daemon-watchdog".into())
        .spawn(move || {
            while !watchdog_state.shutdown.load(Ordering::Acquire) {
                thread::sleep(WATCHDOG_POLL_INTERVAL);
                if watchdog_state.shutdown.load(Ordering::Acquire) {
                    break;
                }
                let should_shutdown = {
                    let sessions_guard = watchdog_state.sessions.lock();
                    let is_empty = sessions_guard
                        .as_ref()
                        .map(|g| g.is_empty())
                        .unwrap_or(true);
                    if !is_empty {
                        drop(sessions_guard);
                        watchdog_state.touch_activity();
                        false
                    } else {
                        let idle_elapsed = watchdog_state
                            .last_active_at
                            .lock()
                            .map(|g| g.elapsed())
                            .unwrap_or(Duration::ZERO);
                        idle_elapsed >= idle_grace
                    }
                };
                if should_shutdown {
                    watchdog_state.shutdown.store(true, Ordering::Release);
                    break;
                }
            }
        })?;

    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let mut worker_handles: Vec<thread::JoinHandle<()>> = Vec::new();

    while !state.shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                // Reap finished worker handles periodically so long-lived daemons never leak them.
                worker_handles.retain(|h| !h.is_finished());

                let conn_state = Arc::clone(&state);
                if let Ok(handle) = thread::Builder::new()
                    .name("berth-daemon-conn".into())
                    .spawn(move || {
                        handle_connection(stream, conn_state);
                    })
                {
                    worker_handles.push(handle);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_LOOP_POLL_INTERVAL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(ACCEPT_LOOP_POLL_INTERVAL);
            }
        }
    }

    // Stop accepting new connections first.
    drop(listener);

    // Wait briefly for in-flight monitor threads to observe `shutdown` and finish cleanup.
    for handle in worker_handles {
        let _ = handle.join();
    }
    let _ = watchdog_handle.join();

    // Never drop in-flight crash/retry lease release HTTP calls on daemon exit: wait up to 3s
    // for any spawned background lease-release threads to complete.
    drain_pending_lease_releases(&state, LEASE_RELEASE_DRAIN_TIMEOUT);

    // Remove socket & PID files right before releasing the exclusive flock.
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&pid_path);
    drop(lock_file);

    Ok(())
}

#[cfg(unix)]
fn handle_connection(mut write_stream: UnixStream, state: Arc<DaemonState>) {
    let _ = write_stream.set_nonblocking(false);
    let _ = write_stream.set_read_timeout(Some(SERVER_INITIAL_READ_TIMEOUT));
    let _ = write_stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let Ok(read_stream) = write_stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_stream);

    let first_req = match read_json_line::<DaemonRequest>(&mut reader) {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err(err) => {
            let _ = write_json_line(
                &mut write_stream,
                &DaemonResponse::Error {
                    message: err.to_string(),
                },
            );
            return;
        }
    };

    match first_req {
        DaemonRequest::Status => {
            let status = state.snapshot_status();
            let _ = write_json_line(&mut write_stream, &DaemonResponse::Status(status));
        }
        DaemonRequest::Stop { force } => {
            if !force {
                let stop_result = match state.sessions.lock() {
                    Ok(sessions_guard) => {
                        let active_count = sessions_guard.len();
                        if active_count > 0 {
                            Err(format!(
                                "{active_count} active session(s) still running; pass force=true to stop"
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    Err(_) => Ok(()),
                };
                match stop_result {
                    Ok(()) => {
                        state.shutdown.store(true, Ordering::Release);
                        let _ = write_json_line(
                            &mut write_stream,
                            &DaemonResponse::StopAck {
                                stopped: true,
                                reason: None,
                            },
                        );
                    }
                    Err(reason) => {
                        state.touch_activity();
                        let _ = write_json_line(
                            &mut write_stream,
                            &DaemonResponse::StopAck {
                                stopped: false,
                                reason: Some(reason),
                            },
                        );
                    }
                }
            } else {
                state.shutdown.store(true, Ordering::Release);
                let _ = write_json_line(
                    &mut write_stream,
                    &DaemonResponse::StopAck {
                        stopped: true,
                        reason: None,
                    },
                );
            }
        }
        DaemonRequest::RegisterSession(reg) => {
            handle_registered_session(reg, &mut write_stream, &mut reader, state);
        }
        DaemonRequest::UpdateChildPgid { .. }
        | DaemonRequest::RegisterCleanupPaths { .. }
        | DaemonRequest::MarkLeaseReleased { .. }
        | DaemonRequest::SessionEnd { .. } => {
            let _ = write_json_line(
                &mut write_stream,
                &DaemonResponse::Error {
                    message: "session control command requires an active RegisterSession stream"
                        .into(),
                },
            );
        }
    }
}

#[cfg(unix)]
fn handle_registered_session(
    reg: SessionRegistration,
    write_stream: &mut UnixStream,
    reader: &mut BufReader<UnixStream>,
    state: Arc<DaemonState>,
) {
    if reg.session_id.trim().is_empty() {
        let _ = write_json_line(
            write_stream,
            &DaemonResponse::Error {
                message: "session_id must not be empty".into(),
            },
        );
        return;
    }

    let session_id = reg.session_id.clone();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let session = MonitoredSession {
        session_id: session_id.clone(),
        berth_pid: reg.berth_pid,
        child_pgid: reg.child_pgid,
        lease_id: reg.lease_id,
        central_base_url: reg.central_base_url,
        bearer_token: reg.bearer_token,
        lease_released: false,
        cleanup_paths: reg.cleanup_paths,
        registered_at_unix: now_unix,
    };

    if let Ok(mut guard) = state.sessions.lock() {
        if guard.contains_key(&session_id) {
            let _ = write_json_line(
                write_stream,
                &DaemonResponse::Error {
                    message: format!("duplicate active session_id `{session_id}`"),
                },
            );
            return;
        }
        guard.insert(session_id.clone(), session);
    }
    state.touch_activity();

    if write_json_line(
        write_stream,
        &DaemonResponse::RegisterAck {
            session_id: session_id.clone(),
        },
    )
    .is_err()
    {
        // Client disappeared before receiving RegisterAck — tear down immediately!
        if let Some(removed) = remove_session(&state, &session_id) {
            teardown_session(removed, false, &state);
        }
        return;
    }

    // Switch read timeout to a responsive poll interval so EOF is observed instantaneously by
    // the kernel while daemon shutdown wakes this monitor thread within <=500ms.
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(SESSION_MONITOR_POLL_TIMEOUT));

    let mut clean_exit = false;
    let mut partial_buf = Vec::new();

    loop {
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }

        match read_json_line_interruptible::<DaemonRequest>(reader, &mut partial_buf) {
            ReadLineEvent::Timeout => continue,
            ReadLineEvent::Eof => break,
            ReadLineEvent::Error(_) => break,
            ReadLineEvent::Message(req) => match req {
                DaemonRequest::UpdateChildPgid {
                    session_id: req_id,
                    child_pgid,
                } => {
                    if req_id != session_id {
                        let _ = write_json_line(
                            write_stream,
                            &DaemonResponse::Error {
                                message: "session_id mismatch on UpdateChildPgid".into(),
                            },
                        );
                        continue;
                    }
                    if let Ok(mut guard) = state.sessions.lock()
                        && let Some(s) = guard.get_mut(&session_id)
                    {
                        s.child_pgid = Some(child_pgid);
                    }
                    state.touch_activity();
                    let _ = write_json_line(write_stream, &DaemonResponse::Ack);
                }
                DaemonRequest::RegisterCleanupPaths {
                    session_id: req_id,
                    cleanup_paths,
                } => {
                    if req_id != session_id {
                        let _ = write_json_line(
                            write_stream,
                            &DaemonResponse::Error {
                                message: "session_id mismatch on RegisterCleanupPaths".into(),
                            },
                        );
                        continue;
                    }
                    if let Ok(mut guard) = state.sessions.lock()
                        && let Some(s) = guard.get_mut(&session_id)
                    {
                        for cp in cleanup_paths {
                            if !s.cleanup_paths.contains(&cp) {
                                s.cleanup_paths.push(cp);
                            }
                        }
                    }
                    state.touch_activity();
                    let _ = write_json_line(write_stream, &DaemonResponse::Ack);
                }
                DaemonRequest::MarkLeaseReleased { session_id: req_id } => {
                    if req_id != session_id {
                        let _ = write_json_line(
                            write_stream,
                            &DaemonResponse::Error {
                                message: "session_id mismatch on MarkLeaseReleased".into(),
                            },
                        );
                        continue;
                    }
                    if let Ok(mut guard) = state.sessions.lock()
                        && let Some(s) = guard.get_mut(&session_id)
                    {
                        s.lease_released = true;
                        // Drop bearer secret from RAM immediately once no longer needed.
                        s.bearer_token = None;
                    }
                    state.touch_activity();
                    let _ = write_json_line(write_stream, &DaemonResponse::Ack);
                }
                DaemonRequest::SessionEnd { session_id: req_id } => {
                    if req_id != session_id {
                        let _ = write_json_line(
                            write_stream,
                            &DaemonResponse::Error {
                                message: "session_id mismatch on SessionEnd".into(),
                            },
                        );
                        continue;
                    }
                    clean_exit = true;
                    break;
                }
                DaemonRequest::Status => {
                    let status = state.snapshot_status();
                    let _ = write_json_line(write_stream, &DaemonResponse::Status(status));
                }
                DaemonRequest::Stop { .. } | DaemonRequest::RegisterSession(_) => {
                    let _ = write_json_line(
                        write_stream,
                        &DaemonResponse::Error {
                            message: "unexpected request on active session stream".into(),
                        },
                    );
                }
            },
        }
    }

    if let Some(removed) = remove_session(&state, &session_id) {
        teardown_session(removed, clean_exit, &state);
    }

    if clean_exit {
        let _ = write_json_line(write_stream, &DaemonResponse::Ack);
    }
}

#[cfg(unix)]
fn remove_session(state: &DaemonState, session_id: &str) -> Option<MonitoredSession> {
    let removed = state
        .sessions
        .lock()
        .ok()
        .and_then(|mut guard| guard.remove(session_id));
    state.touch_activity();
    removed
}

#[cfg(unix)]
fn teardown_session(session: MonitoredSession, _clean_exit: bool, state: &Arc<DaemonState>) {
    // 1. Kill child process group (on crash unconditionally; on clean exit if any stray
    //    descendants such as `codex app-server` / MCP / proxy helpers are still alive).
    if let Some(pgid) = session.child_pgid {
        let killed = kill_process_group_reap(pgid, state.daemon_pgid);
        if killed {
            state.cleaned_orphans.fetch_add(1, Ordering::AcqRel);
        }
    }

    // 2. Release any unreleased Berth Central lease asynchronously (both on abrupt disconnect
    //    and on clean exit if the client's release call failed transiently and therefore did
    //    not send `MarkLeaseReleased`), tracking the JoinHandle so daemon exit waits up to 3s.
    if !session.lease_released
        && let (Some(lease_id), Some(central_url), Some(token)) = (
            session.lease_id,
            session.central_base_url,
            session.bearer_token,
        )
    {
        let cleaned_leases = Arc::clone(state);
        if let Ok(handle) = thread::Builder::new()
            .name("berth-daemon-lease-release".into())
            .spawn(move || {
                let cfg = build_lease_release_config(&central_url);
                if release_lease_with_token(&cfg, &token, &lease_id).is_ok() {
                    cleaned_leases
                        .cleaned_leases
                        .fetch_add(1, Ordering::AcqRel);
                }
            })
            && let Ok(mut pending) = state.pending_lease_releases.lock()
        {
            pending.retain(|h| !h.is_finished());
            pending.push(handle);
        }
    }

    // 3. Clean up ephemeral paths (bridge socket dirs, temp dirs/files — guarded against
    //    system/home roots).
    for path in &session.cleanup_paths {
        safe_cleanup_path(path);
    }
}

#[cfg(unix)]
fn drain_pending_lease_releases(state: &DaemonState, timeout: Duration) {
    let mut handles: Vec<thread::JoinHandle<()>> = match state.pending_lease_releases.lock() {
        Ok(mut guard) => std::mem::take(&mut *guard),
        Err(_) => return,
    };
    if handles.is_empty() {
        return;
    }

    let deadline = Instant::now() + timeout;
    loop {
        let mut remaining = Vec::with_capacity(handles.len());
        for handle in handles {
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                remaining.push(handle);
            }
        }
        handles = remaining;
        if handles.is_empty() || Instant::now() >= deadline {
            break;
        }
        let sleep_for = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(20));
        thread::sleep(sleep_for);
    }
    for handle in handles {
        if handle.is_finished() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
fn build_lease_release_config(central_base_url: &str) -> BerthConfig {
    let allow_insecure_http_for_tests = central_base_url.starts_with("http://127.0.0.1")
        || central_base_url.starts_with("http://localhost");

    let mgmt_entries = if allow_insecure_http_for_tests {
        Vec::new()
    } else {
        fs::read_to_string(BerthPaths::from_env().config_file)
            .ok()
            .and_then(|raw| serde_json::from_str::<BerthConfig>(&raw).ok())
            .map(|cfg| cfg.mgmt_entries)
            .unwrap_or_default()
    };

    BerthConfig {
        schema: BERTH_CONFIG_SCHEMA.to_string(),
        central_url: central_base_url.to_string(),
        api_key: String::new(),
        platform_keys: BTreeMap::new(),
        user_session: None,
        mgmt_entries,
        zone_preference: "auto".to_string(),
        isolation_mode: IsolationMode::Auto,
        allow_insecure_http_for_tests,
    }
}

/// Safely terminates all processes in `pgid` (`SIGTERM` -> up to 300ms poll -> `SIGKILL`).
///
/// Guards `pgid > 1 && pgid != daemon_pgid && pgid != current_pid`.
/// Returns `true` if the process group was alive and signaled, `false` if already gone or unsafe.
#[cfg(unix)]
fn kill_process_group_reap(pgid: i32, daemon_pgid: i32) -> bool {
    let self_pid = std::process::id() as i32;
    if pgid <= 1 || pgid == daemon_pgid || pgid == self_pid {
        return false;
    }
    let Some(pid) = rustix::process::Pid::from_raw(pgid) else {
        return false;
    };

    match rustix::process::kill_process_group(pid, rustix::process::Signal::TERM) {
        Ok(()) => {}
        Err(rustix::io::Errno::SRCH) => return false,
        Err(_) => {
            // Even on partial error, verify if any member is still reachable.
            if rustix::process::test_kill_process_group(pid).is_err() {
                return false;
            }
        }
    }

    let deadline = Instant::now() + PGID_KILL_GRACE;
    while Instant::now() < deadline {
        if let Err(rustix::io::Errno::SRCH) = rustix::process::test_kill_process_group(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    let kill_settle = Instant::now() + Duration::from_millis(100);
    while Instant::now() < kill_settle {
        if let Err(rustix::io::Errno::SRCH) = rustix::process::test_kill_process_group(pid) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Removes an ephemeral file, socket, symlink, or directory without risking system or home roots.
#[cfg(unix)]
fn safe_cleanup_path(path: &Path) {
    if !is_safe_ephemeral_cleanup_path(path) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        let _ = fs::remove_file(path);
    } else {
        let _ = fs::remove_dir_all(path);
    }
}

#[cfg(unix)]
fn is_safe_ephemeral_cleanup_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let normal_components: usize = path
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    // Never delete `/` or top-level roots like `/tmp`, `/var`, `/Users`, `/home`.
    if normal_components < 2 {
        return false;
    }
    if let Some(home) = dirs::home_dir()
        && path == home
    {
        return false;
    }
    true
}

#[cfg(unix)]
fn ensure_private_dir_0700(dir: &Path) -> Result<(), BerthError> {
    if !dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                BerthError::Io(format!(
                    "create private directory {}: {e}",
                    dir.display()
                ))
            })?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        BerthError::Io(format!(
            "chmod 0700 on directory {}: {e}",
            dir.display()
        ))
    })?;
    Ok(())
}

#[cfg(unix)]
fn write_json_line<T: Serialize>(stream: &mut UnixStream, msg: &T) -> Result<(), BerthError> {
    let mut bytes = serde_json::to_vec(msg)?;
    if bytes.len() + 1 > MAX_PROTOCOL_LINE_BYTES {
        return Err(BerthError::Transport(format!(
            "daemon protocol message exceeds {MAX_PROTOCOL_LINE_BYTES} byte limit"
        )));
    }
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .map_err(|e| BerthError::Transport(format!("write daemon UDS frame: {e}")))?;
    stream
        .flush()
        .map_err(|e| BerthError::Transport(format!("flush daemon UDS frame: {e}")))?;
    Ok(())
}

#[cfg(unix)]
fn read_json_line<T: DeserializeOwned>(
    reader: &mut BufReader<UnixStream>,
) -> Result<Option<T>, BerthError> {
    let mut buf = Vec::new();
    let max_read = (MAX_PROTOCOL_LINE_BYTES + 1) as u64;
    let n = reader
        .by_ref()
        .take(max_read)
        .read_until(b'\n', &mut buf)
        .map_err(|e| BerthError::Transport(format!("read daemon UDS frame: {e}")))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_PROTOCOL_LINE_BYTES {
        return Err(BerthError::Transport(format!(
            "daemon protocol line exceeds {MAX_PROTOCOL_LINE_BYTES} byte limit"
        )));
    }
    if !buf.ends_with(b"\n") {
        return Err(BerthError::Transport(
            "unexpected EOF before newline on daemon UDS frame".into(),
        ));
    }
    let parsed = serde_json::from_slice::<T>(&buf)?;
    Ok(Some(parsed))
}

#[cfg(unix)]
enum ReadLineEvent<T> {
    Message(T),
    Timeout,
    Eof,
    Error(#[allow(dead_code)] BerthError),
}

#[cfg(unix)]
fn read_json_line_interruptible<T: DeserializeOwned>(
    reader: &mut BufReader<UnixStream>,
    buf: &mut Vec<u8>,
) -> ReadLineEvent<T> {
    let remaining = (MAX_PROTOCOL_LINE_BYTES + 1).saturating_sub(buf.len()) as u64;
    if remaining == 0 {
        buf.clear();
        return ReadLineEvent::Error(BerthError::Transport(format!(
            "daemon protocol line exceeds {MAX_PROTOCOL_LINE_BYTES} byte limit"
        )));
    }

    match reader.by_ref().take(remaining).read_until(b'\n', buf) {
        Ok(0) => {
            if buf.is_empty() {
                ReadLineEvent::Eof
            } else {
                buf.clear();
                ReadLineEvent::Error(BerthError::Transport(
                    "unexpected EOF mid-frame on daemon session stream".into(),
                ))
            }
        }
        Ok(_) => {
            if buf.len() > MAX_PROTOCOL_LINE_BYTES {
                buf.clear();
                return ReadLineEvent::Error(BerthError::Transport(format!(
                    "daemon protocol line exceeds {MAX_PROTOCOL_LINE_BYTES} byte limit"
                )));
            }
            if !buf.ends_with(b"\n") {
                // Partial read before EOF or short buffer — keep waiting until newline or EOF.
                return ReadLineEvent::Timeout;
            }
            let line = std::mem::take(buf);
            match serde_json::from_slice::<T>(&line) {
                Ok(msg) => ReadLineEvent::Message(msg),
                Err(err) => ReadLineEvent::Error(BerthError::Json(err.to_string())),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            ReadLineEvent::Timeout
        }
        Err(e) if e.kind() == io::ErrorKind::Interrupted => ReadLineEvent::Timeout,
        Err(e) => ReadLineEvent::Error(BerthError::Transport(format!(
            "read daemon session stream: {e}"
        ))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use tempfile::TempDir;

    struct TestDaemon {
        state_dir: PathBuf,
        shutdown: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<anyhow::Result<()>>>,
        _temp: TempDir,
    }

    impl TestDaemon {
        fn start(idle_grace_secs: u64) -> Self {
            let temp = TempDir::new().expect("create temp dir for test daemon");
            let state_dir = temp.path().join("st");
            let shutdown = Arc::new(AtomicBool::new(false));
            let (ready_tx, ready_rx) = mpsc::channel();

            let dir_clone = state_dir.clone();
            let shut_clone = Arc::clone(&shutdown);
            let handle = thread::spawn(move || {
                run_daemon_server(dir_clone, idle_grace_secs, shut_clone, Some(ready_tx))
            });

            ready_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("test daemon failed to start in time");

            Self {
                state_dir,
                shutdown,
                handle: Some(handle),
                _temp: temp,
            }
        }

        fn state_dir(&self) -> &Path {
            &self.state_dir
        }

        fn join(mut self) -> anyhow::Result<()> {
            self.shutdown.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                h.join().expect("daemon thread panicked")
            } else {
                Ok(())
            }
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn abrupt_client_drop_kills_orphan_process_group_and_cleans_paths() {
        let daemon = TestDaemon::start(60);

        // Spawn a real `sleep 30` child in its own process group.
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn sleep 30 child");
        let child_pgid = child.id() as i32;

        // Create ephemeral cleanup targets (both file and directory).
        let ephem_dir = daemon.state_dir().join("ephem-bridge-dir");
        fs::create_dir_all(&ephem_dir).expect("create ephem dir");
        fs::write(ephem_dir.join("bridge.sock"), b"dummy").expect("write ephem inner file");
        let ephem_file = daemon.state_dir().join("ephem-temp.txt");
        fs::write(&ephem_file, b"temp").expect("write ephem file");

        let client = DaemonClient::connect(daemon.state_dir()).expect("connect to test daemon");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-crash-orphan".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: None,
                central_base_url: None,
                bearer_token: None,
                cleanup_paths: vec![ephem_dir.clone(), ephem_file.clone()],
            })
            .expect("register session");
        handle
            .update_child_pgid(child_pgid)
            .expect("update child pgid");

        let before = query_daemon_status(daemon.state_dir()).expect("query active status");
        assert_eq!(before.active_sessions.len(), 1);
        assert_eq!(before.active_sessions[0].child_pgid, Some(child_pgid));

        // Abruptly drop the session handle WITHOUT calling `finish_cleanly()`!
        let drop_started = Instant::now();
        drop(handle);

        // Reap our test child as the daemon kills its process group — must happen well under 1s!
        let mut reaped_status = None;
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if let Some(st) = child.try_wait().expect("try_wait sleep child") {
                reaped_status = Some(st);
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let status = reaped_status.expect("daemon did not kill orphan sleep 30 within 1s");
        assert!(
            !status.success(),
            "killed orphan should exit abnormally by signal, got {status:?}"
        );
        assert!(
            drop_started.elapsed() < Duration::from_secs(1),
            "orphan cleanup exceeded 1s"
        );

        // Wait briefly for post-kill cleanup & status counter update.
        let mut after = query_daemon_status(daemon.state_dir()).expect("query status after crash");
        let cleanup_deadline = Instant::now() + Duration::from_secs(1);
        while (after.cleaned_orphans < 1 || ephem_dir.exists() || ephem_file.exists())
            && Instant::now() < cleanup_deadline
        {
            thread::sleep(Duration::from_millis(20));
            after = query_daemon_status(daemon.state_dir()).expect("query status retry");
        }

        assert!(
            after.cleaned_orphans >= 1,
            "expected cleaned_orphans >= 1, got {}",
            after.cleaned_orphans
        );
        assert!(after.active_sessions.is_empty());
        assert!(!ephem_dir.exists(), "ephemeral directory should be removed");
        assert!(!ephem_file.exists(), "ephemeral file should be removed");

        daemon.join().expect("clean daemon shutdown");
    }

    #[test]
    fn abrupt_client_drop_releases_berth_lease_and_never_exposes_bearer_token() {
        let daemon = TestDaemon::start(60);

        // Spin up a minimal loopback HTTP server acting as Berth Central.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let port = listener.local_addr().unwrap().port();
        let (req_tx, req_rx) = mpsc::channel::<String>();
        let server_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = req_tx.send(req);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = stream.flush();
            }
        });

        let secret_token = "berth-super-secret-ram-only-token-999";
        let reg = SessionRegistration {
            session_id: "sess-lease-crash".into(),
            berth_pid: std::process::id(),
            child_pgid: None,
            lease_id: Some("lease-xyz-42".into()),
            central_base_url: Some(format!("http://127.0.0.1:{port}")),
            bearer_token: Some(secret_token.into()),
            cleanup_paths: Vec::new(),
        };
        assert!(
            !format!("{reg:?}").contains(secret_token),
            "Debug formatting must redact bearer_token"
        );

        let client = DaemonClient::connect(daemon.state_dir()).expect("connect");
        let handle = client.register_session(reg).expect("register session");

        // Status JSON must NEVER leak bearer_token.
        let status = query_daemon_status(daemon.state_dir()).expect("status");
        let status_json = serde_json::to_string(&status).expect("serialize status");
        assert!(
            !status_json.contains(secret_token),
            "DaemonStatus JSON must NEVER contain bearer_token"
        );
        assert_eq!(status.active_sessions.len(), 1);

        // Simulate abrupt crash without `MarkLeaseReleased` or `finish_cleanly`.
        drop(handle);

        let received = req_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("daemon did not call DELETE lease on abrupt disconnect");
        assert!(
            received.starts_with("DELETE /api/v1/ags/leases/lease-xyz-42 HTTP/1.1"),
            "unexpected HTTP request line: {received}"
        );
        assert!(
            received.contains(&format!("Authorization: Bearer {secret_token}")),
            "missing Bearer authorization header in lease release request"
        );

        let _ = server_thread.join();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut after = query_daemon_status(daemon.state_dir()).expect("status after release");
        while after.cleaned_leases < 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
            after = query_daemon_status(daemon.state_dir()).expect("status retry");
        }
        assert!(
            after.cleaned_leases >= 1,
            "expected cleaned_leases >= 1, got {}",
            after.cleaned_leases
        );

        daemon.join().expect("shutdown");
    }

    #[test]
    fn clean_session_end_and_stop_refuses_when_active() {
        let daemon = TestDaemon::start(60);

        let ephem_file = daemon.state_dir().join("clean-exit.tmp");
        fs::write(&ephem_file, b"ok").expect("write ephem");

        let client = DaemonClient::connect(daemon.state_dir()).expect("connect");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-clean".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some("lease-clean".into()),
                central_base_url: Some("http://127.0.0.1:9".into()),
                bearer_token: Some("tok-clean".into()),
                cleanup_paths: vec![ephem_file.clone()],
            })
            .expect("register");

        // Non-forced stop must refuse while a session is active.
        assert!(
            !stop_daemon(daemon.state_dir(), false).expect("non-forced stop"),
            "stop(force=false) must refuse while session is active"
        );

        handle
            .mark_lease_released()
            .expect("mark lease released");
        let mid = query_daemon_status(daemon.state_dir()).expect("mid status");
        assert!(mid.active_sessions[0].lease_released);

        handle.end_session().expect("end session cleanly");

        let after = query_daemon_status(daemon.state_dir()).expect("after clean end");
        assert!(after.active_sessions.is_empty());
        assert_eq!(after.cleaned_orphans, 0);
        assert_eq!(after.cleaned_leases, 0);
        assert!(!ephem_file.exists(), "SessionEnd must remove cleanup_paths");

        // Now non-forced stop succeeds cleanly!
        assert!(stop_daemon(daemon.state_dir(), false).expect("stop when idle"));
        daemon.join().expect("daemon exited cleanly");
    }

    #[test]
    fn daemon_auto_exits_after_idle_grace_and_cleans_socket_and_pid() {
        let temp = TempDir::new().expect("tempdir");
        let state_dir = temp.path().join("idle-st");
        let shutdown = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel();

        let dir_clone = state_dir.clone();
        let shut_clone = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            run_daemon_server(dir_clone, 1, shut_clone, Some(ready_tx))
        });

        ready_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("idle daemon started");

        assert!(daemon_socket_path(&state_dir).exists());
        assert!(daemon_pid_path(&state_dir).exists());

        // Wait up to 3s for idle_grace_secs=1 auto-exit.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !handle.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(handle.is_finished(), "daemon did not auto-exit after idle grace");
        handle
            .join()
            .expect("join idle daemon")
            .expect("idle daemon exited ok");
        assert!(
            !daemon_socket_path(&state_dir).exists(),
            "daemon.sock must be removed on idle exit"
        );
        assert!(
            !daemon_pid_path(&state_dir).exists(),
            "daemon.pid must be removed on idle exit"
        );
    }

    #[test]
    fn single_instance_flock_prevents_second_daemon_for_same_state_dir() {
        let daemon = TestDaemon::start(60);
        let second_shutdown = Arc::new(AtomicBool::new(false));
        // Second daemon on the same state_dir must return Ok(()) immediately without disturbing
        // the live daemon's socket!
        run_daemon_server(daemon.state_dir().to_path_buf(), 60, second_shutdown, None)
            .expect("second daemon exits cleanly on flock contention");

        let status = query_daemon_status(daemon.state_dir())
            .expect("first daemon remains healthy after second daemon flock check");
        assert_eq!(status.pid, std::process::id());
        daemon.join().expect("shutdown");
    }

    #[test]
    fn rejects_oversized_protocol_frame_over_64kib() {
        let daemon = TestDaemon::start(60);
        let mut stream =
            UnixStream::connect(daemon_socket_path(daemon.state_dir())).expect("connect raw");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut huge = vec![b'a'; MAX_PROTOCOL_LINE_BYTES + 128];
        huge.push(b'\n');
        let _ = stream.write_all(&huge);
        let _ = stream.flush();

        let mut reader = BufReader::new(stream);
        let reply = read_json_line::<DaemonResponse>(&mut reader).expect("read error response");
        assert!(
            matches!(reply, Some(DaemonResponse::Error { .. })),
            "expected Error response for >64 KiB frame, got {reply:?}"
        );
        daemon.join().expect("shutdown");
    }

    #[test]
    fn safe_cleanup_guard_refuses_system_and_home_roots() {
        assert!(!is_safe_ephemeral_cleanup_path(Path::new("/")));
        assert!(!is_safe_ephemeral_cleanup_path(Path::new("/tmp")));
        assert!(!is_safe_ephemeral_cleanup_path(Path::new("/Users")));
        assert!(!is_safe_ephemeral_cleanup_path(Path::new("relative/path")));
        if let Some(home) = dirs::home_dir() {
            assert!(!is_safe_ephemeral_cleanup_path(&home));
        }
        assert!(is_safe_ephemeral_cleanup_path(Path::new(
            "/tmp/berth-bridge-123"
        )));
    }

    #[test]
    fn register_cleanup_paths_removes_temp_dirs_on_abrupt_drop() {
        let daemon = TestDaemon::start(60);
        let ephem_tmp = daemon.state_dir().join("ephem-tmp-test");
        let inner = ephem_tmp.join("bridge.sock");
        fs::create_dir_all(&ephem_tmp).expect("create ephem tmp dir");
        fs::write(&inner, b"dummy").expect("write inner file");

        let client = DaemonClient::connect(daemon.state_dir()).expect("connect");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-reg-cleanup".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: None,
                central_base_url: None,
                bearer_token: None,
                cleanup_paths: Vec::new(),
            })
            .expect("register session");

        handle
            .register_cleanup_paths(vec![ephem_tmp.clone()])
            .expect("register_cleanup_paths ack");

        // Simulate abrupt SIGKILL/drop without end_session: daemon must remove ephem_tmp.
        drop(handle);

        let deadline = Instant::now() + Duration::from_secs(2);
        while ephem_tmp.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !ephem_tmp.exists(),
            "registered cleanup_paths must be removed on abrupt drop"
        );
        daemon.join().expect("shutdown");
    }

    #[test]
    fn daemon_stop_waits_for_inflight_lease_release_including_clean_exit_retry() {
        let daemon = TestDaemon::start(60);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let port = listener.local_addr().unwrap().port();
        let completed = Arc::new(AtomicBool::new(false));
        let completed_srv = Arc::clone(&completed);
        let server_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                // Delay reply slightly so daemon stop must actively wait on the JoinHandle.
                thread::sleep(Duration::from_millis(250));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = stream.flush();
                completed_srv.store(true, Ordering::Release);
            }
        });

        let client = DaemonClient::connect(daemon.state_dir()).expect("connect");
        let handle = client
            .register_session(SessionRegistration {
                session_id: "sess-retry-lease".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some("lease-retry-7".into()),
                central_base_url: Some(format!("http://127.0.0.1:{port}")),
                bearer_token: Some("tok-retry-7".into()),
                cleanup_paths: Vec::new(),
            })
            .expect("register session");

        // Close session cleanly WITHOUT `mark_lease_released()` (simulating transient client
        // failure on release_lease_with_token) and immediately request daemon stop!
        handle.finish_cleanly().expect("finish cleanly");
        assert!(stop_daemon(daemon.state_dir(), false).expect("stop daemon"));
        daemon.join().expect("daemon exited cleanly");

        assert!(
            completed.load(Ordering::Acquire),
            "daemon must wait for in-flight lease release before exiting"
        );
        let _ = server_thread.join();
    }
}
