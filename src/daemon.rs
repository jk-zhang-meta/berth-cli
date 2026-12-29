//! Unified cross-platform background session supervisor (`berth __daemon`).
//!
//! Guarantees that exiting or abruptly killing `bh` (`SIGKILL`, `SIGHUP`, terminal close,
//! panic, OOM) NEVER leaves behind orphaned agent subtrees (VM helpers, MCP servers,
//! proxy helpers) or unreleased Berth Central leases, and NEVER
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
use crate::berth::{BERTH_CONFIG_SCHEMA, BerthConfig, BerthPaths, release_lease_with_token};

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
    /// Optional capability tokens advertised by the running supervisor daemon
    /// (empty on legacy pre-8.14.0 daemons, decoded safely via `#[serde(default)]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocol_features: Vec<String>,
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
    UpdateLease {
        session_id: String,
        lease_id: String,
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

/// Guard holding a disarmed unacknowledged initial daemon registration stream
/// alive until clean session exit (R9 P1-09).
///
/// When an initial `RegisterSession` times out waiting for `RegisterAck` against
/// a slow legacy `87434fb` daemon, dropping the socket immediately causes the
/// daemon's delayed `write_json_line(RegisterAck)` to fail with `EPIPE` and run
/// immediate crash teardown (releasing the live lease and deleting `rebind_dir`!).
/// Queuing `MarkLeaseReleased` + `SessionEnd` while keeping BOTH halves open
/// inside this guard guarantees the slow daemon's `RegisterAck` succeeds, disarms
/// the lease, and removes the registration cleanly without touching live state!
pub struct DisarmedDaemonRegistration {
    #[cfg(unix)]
    parked: Option<(UnixStream, BufReader<UnixStream>, String)>,
}

impl fmt::Debug for DisarmedDaemonRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisarmedDaemonRegistration").finish()
    }
}

impl DisarmedDaemonRegistration {
    /// Cleanly retires the disarmed initial registration at normal session exit.
    pub fn finish_cleanly(#[allow(unused_mut)] mut self) {
        #[cfg(unix)]
        if let Some((mut stream, _reader, sid)) = self.parked.take() {
            let _ = write_json_line(
                &mut stream,
                &DaemonRequest::MarkLeaseReleased {
                    session_id: sid.clone(),
                },
            );
            let _ = write_json_line(&mut stream, &DaemonRequest::SessionEnd { session_id: sid });
            let _ = stream.shutdown(Shutdown::Write);
        }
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
        self.register_session_guarded(reg).map_err(|(err, _)| err)
    }

    /// Like [`Self::register_session`], but on any read timeout or unexpected
    /// response AFTER `RegisterSession` has been written to the socket, disarms
    /// the registration (`MarkLeaseReleased` + `SessionEnd`) and returns a
    /// [`DisarmedDaemonRegistration`] guard keeping both socket halves open for
    /// the session lifetime so a slow legacy `87434fb` daemon's delayed
    /// `RegisterAck` NEVER hits `EPIPE` and tears down the live lease (R9 P1-09)!
    pub fn register_session_guarded(
        &self,
        reg: SessionRegistration,
    ) -> Result<DaemonSessionHandle, (BerthError, Option<DisarmedDaemonRegistration>)> {
        self.register_session_guarded_with_timeout(reg, None)
    }

    fn register_session_guarded_with_timeout(
        &self,
        reg: SessionRegistration,
        timeout_override: Option<Duration>,
    ) -> Result<DaemonSessionHandle, (BerthError, Option<DisarmedDaemonRegistration>)> {
        let mut write_stream = self.take_or_connect().map_err(|e| (e, None))?;
        if let Some(t) = timeout_override {
            let _ = write_stream.set_read_timeout(Some(t));
            let _ = write_stream.set_write_timeout(Some(t));
        }
        let read_stream = write_stream
            .try_clone()
            .map_err(|e| (BerthError::Io(format!("clone daemon stream: {e}")), None))?;
        let mut reader = BufReader::new(read_stream);

        let expected_id = reg.session_id.clone();
        let saved_reg = reg.clone();
        if let Err(err) = write_json_line(&mut write_stream, &DaemonRequest::RegisterSession(reg)) {
            return Err((err, None));
        }

        let has_cleanup = !saved_reg.cleanup_paths.is_empty() || saved_reg.child_pgid.is_some();
        let disarm = |mut ws: UnixStream, rd: BufReader<UnixStream>, sid: String| {
            // R9 P1-09 / R10-P1-01: Always queue `MarkLeaseReleased` immediately so
            // the live lease is NEVER released on teardown. When the registration
            // carries `cleanup_paths` or `child_pgid` (e.g. live `rebind_dir`),
            // DEFER `SessionEnd` until `DisarmedDaemonRegistration::finish_cleanly()`
            // because both modern and `87434fb` daemons delete `cleanup_paths` on
            // `SessionEnd`! Keeping BOTH socket halves open until `finish_cleanly()`
            // prevents BOTH EPIPE teardown AND premature `rebind_dir` removal!
            let _ = write_json_line(
                &mut ws,
                &DaemonRequest::MarkLeaseReleased {
                    session_id: sid.clone(),
                },
            );
            if !has_cleanup {
                let _ = write_json_line(
                    &mut ws,
                    &DaemonRequest::SessionEnd {
                        session_id: sid.clone(),
                    },
                );
            }
            DisarmedDaemonRegistration {
                parked: Some((ws, rd, sid)),
            }
        };

        match read_json_line::<DaemonResponse>(&mut reader) {
            Ok(Some(DaemonResponse::RegisterAck { session_id })) => {
                let stream_owns_cleanup =
                    !saved_reg.cleanup_paths.is_empty() || saved_reg.child_pgid.is_some();
                Ok(DaemonSessionHandle {
                    write_stream: Some(write_stream),
                    reader: Some(reader),
                    socket_path: self.socket_path.clone(),
                    registration: saved_reg,
                    session_id: if session_id.is_empty() {
                        expected_id
                    } else {
                        session_id
                    },
                    finished: false,
                    stream_desynced: false,
                    cached_supports_update_lease: None,
                    stream_owns_cleanup,
                    parked_streams: Vec::new(),
                    disarmed_candidates: Vec::new(),
                    #[cfg(test)]
                    io_timeout_override: timeout_override,
                })
            }
            Ok(Some(DaemonResponse::Error { message })) => Err((
                BerthError::Transport(format!("daemon rejected session registration: {message}")),
                None,
            )),
            Ok(Some(other)) => {
                let guard = disarm(write_stream, reader, expected_id);
                Err((
                    BerthError::Transport(format!(
                        "unexpected daemon response to RegisterSession: {other:?}"
                    )),
                    Some(guard),
                ))
            }
            Ok(None) => Err((
                BerthError::Transport("daemon closed connection before RegisterAck".into()),
                None,
            )),
            Err(read_err) => {
                let guard = disarm(write_stream, reader, expected_id);
                Err((read_err, Some(guard)))
            }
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
    socket_path: PathBuf,
    registration: SessionRegistration,
    session_id: String,
    finished: bool,
    /// Set when an I/O read timeout leaves a potentially delayed `Ack` unread
    /// on the active session stream so a subsequent `update_lease` opens a
    /// clean replacement stream instead of reading stale buffered replies.
    stream_desynced: bool,
    /// Cached daemon capability probe result (`Some(true)` for modern `>= 8.14.0`,
    /// `Some(false)` for legacy `87434fb`). Avoids repeated `Status` probes on
    /// long-lived sessions and keeps legacy `87434fb` status responses well under
    /// the 64 KiB frame cap (R8 P2-02).
    cached_supports_update_lease: Option<bool>,
    /// Whether the currently active stream holds `cleanup_paths` or `child_pgid`
    /// that must NOT be torn down mid-session when swapped (R8 P2-02).
    stream_owns_cleanup: bool,
    /// Candidate replacement or retired streams kept open (BOTH read and write
    /// halves!) until `finish_cleanly` / drop so:
    /// - A slow daemon writing a delayed `RegisterAck`/`Ack` NEVER hits `EPIPE`
    ///   and triggers premature lease release (R6 P1-03), and
    /// - A retired session (modern OR legacy `87434fb`) holding `cleanup_paths`
    ///   or `child_pgid` NEVER runs `teardown_session` and deletes active
    ///   `cleanup_paths` / kills `child_pgid` mid-session (R6 P2-05 / R7 P2-01)!
    parked_streams: Vec<(UnixStream, BufReader<UnixStream>, String)>,
    /// Failed/timed-out lease-only replacement candidate streams that already had
    /// `MarkLeaseReleased` + `SessionEnd` queued while keeping their read half
    /// open until daemon EOF so delayed `RegisterAck` never hits `EPIPE`, and
    /// reaped automatically once the daemon closes its side (R9 P2-01).
    disarmed_candidates: Vec<(UnixStream, UnixStream)>,
    #[cfg(test)]
    io_timeout_override: Option<Duration>,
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
        self.registration.child_pgid = Some(child_pgid);
        // R9 P2-04: Record cleanup ownership BEFORE awaiting Ack so a delayed
        // Ack timeout can never cause this cleanup-owning stream to be retired
        // as lease-only!
        self.stream_owns_cleanup = true;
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
        for cp in &cleanup_paths {
            if !self.registration.cleanup_paths.contains(cp) {
                self.registration.cleanup_paths.push(cp.clone());
            }
        }
        if !self.registration.cleanup_paths.is_empty() {
            // R9 P2-04: Mark cleanup ownership BEFORE awaiting Ack.
            self.stream_owns_cleanup = true;
        }
        self.send_and_expect_ack(&DaemonRequest::RegisterCleanupPaths {
            session_id: self.session_id.clone(),
            cleanup_paths,
        })
    }

    fn io_timeout(&self) -> Duration {
        #[cfg(test)]
        if let Some(ov) = self.io_timeout_override {
            return ov;
        }
        CLIENT_IO_TIMEOUT
    }

    fn reap_closed_disarmed_candidates(&mut self) {
        self.disarmed_candidates.retain_mut(|(_ws, rd)| {
            let _ = rd.set_nonblocking(true);
            let mut buf = [0u8; 256];
            loop {
                match rd.read(&mut buf) {
                    Ok(0) => return false,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let _ = rd.set_nonblocking(false);
                        return true;
                    }
                    Err(_) => return false,
                }
            }
        });
    }

    fn disarm_candidate_stream(
        &mut self,
        mut stream: UnixStream,
        reader: BufReader<UnixStream>,
        session_id: String,
    ) {
        self.reap_closed_disarmed_candidates();
        // R6 P1-03 / R9 P2-01: Queue `MarkLeaseReleased` + `SessionEnd` on this
        // lease-only candidate (which has empty `cleanup_paths` and `child_pgid: None`)
        // while keeping the read half open until daemon EOF so:
        // 1. A slow legacy `87434fb` daemon's delayed `RegisterAck` NEVER hits `EPIPE`
        //    and releases the live lease, AND
        // 2. The daemon immediately processes `MarkLeaseReleased` + `SessionEnd` and
        //    frees the session slot (reaped from `disarmed_candidates` on EOF — O(1)!)
        let _ = write_json_line(
            &mut stream,
            &DaemonRequest::MarkLeaseReleased {
                session_id: session_id.clone(),
            },
        );
        let _ = write_json_line(&mut stream, &DaemonRequest::SessionEnd { session_id });
        let rd = reader.into_inner();
        self.disarmed_candidates.push((stream, rd));
    }

    fn query_live_daemon_supports_update_lease(&mut self) -> Result<bool, BerthError> {
        if let Some(cached) = self.cached_supports_update_lease {
            return Ok(cached);
        }
        // R7 P2-01: ALWAYS probe `Status` on a separate short-lived connection
        // (NEVER multiplexed onto the active session stream) so a delayed `Ack`
        // from an earlier timed-out live `UpdateLease` can never desynchronize
        // capability detection or subsequent lease updates!
        let mut probe_write = UnixStream::connect(&self.socket_path).map_err(|e| {
            BerthError::Transport(format!("connect supervisor daemon for status probe: {e}"))
        })?;
        let timeout = self.io_timeout();
        let _ = probe_write.set_read_timeout(Some(timeout));
        let _ = probe_write.set_write_timeout(Some(timeout));
        let probe_read = probe_write
            .try_clone()
            .map_err(|e| BerthError::Io(format!("clone daemon probe stream: {e}")))?;
        let mut probe_reader = BufReader::new(probe_read);
        write_json_line(&mut probe_write, &DaemonRequest::Status)?;
        match read_json_line::<DaemonResponse>(&mut probe_reader)? {
            Some(DaemonResponse::Status(status)) => {
                let supported = status.protocol_features.iter().any(|f| f == "update_lease");
                self.cached_supports_update_lease = Some(supported);
                Ok(supported)
            }
            other => Err(BerthError::Transport(format!(
                "unexpected daemon status probe response: {other:?}"
            ))),
        }
    }

    /// Updates the session's active Berth Central lease ID after lease reacquisition
    /// or replacement so abrupt termination always releases the current replacement lease.
    ///
    /// Probes daemon capabilities via an isolated `Status` connection first:
    /// - Modern (`>= 8.14.0`, `"update_lease"`) daemons update the lease in-place on
    ///   the live stream (or reconnect via two-phase lease-free registration if the
    ///   stream broke or previously timed out and desynced).
    /// - Legacy (`87434fb`) daemons never receive unknown `UpdateLease` frames (which
    ///   would tear down their JSON decoder and lose crash supervision); instead we
    ///   seamlessly establish a replacement `RegisterSession`.
    /// - Superseded old streams and timed-out candidate streams always receive
    ///   `MarkLeaseReleased` ONLY and stay parked (BOTH halves open) until
    ///   `finish_cleanly()` so teardown can NEVER prematurely release the live lease
    ///   or delete active `cleanup_paths` / signal `child_pgid` mid-session!
    pub fn update_lease(&mut self, lease_id: String) -> Result<(), BerthError> {
        self.reap_closed_disarmed_candidates();
        let is_timeout = |e: &BerthError| {
            let lower = e.to_string().to_ascii_lowercase();
            lower.contains("timed out")
                || lower.contains("would block")
                || lower.contains("resource temporarily unavailable")
        };

        let was_cached_capability = self.cached_supports_update_lease.is_some();
        let mut supports_update_lease = self.query_live_daemon_supports_update_lease()?;
        self.registration.lease_id = Some(lease_id.clone());

        let mut old_stream_died = false;
        let restore_cleanup_on_confirmed_stream = |ws: &mut UnixStream,
                                                   rd: &mut BufReader<UnixStream>,
                                                   sid: &str,
                                                   reg: &SessionRegistration|
         -> (bool, bool) {
            // R9 P2-03 / R10-P2-05 / R10-P2-06: After an actual daemon crash,
            // restore `cleanup_paths` and `child_pgid` on the confirmed stream
            // and strictly validate each `Ack` reply; on any write/read error
            // or timeout, mark the stream desynchronized so a delayed cleanup
            // `Ack` can NEVER satisfy a subsequent `UpdateLease`!
            let mut owns_cleanup = false;
            let mut desynced = false;
            if !reg.cleanup_paths.is_empty() {
                let paths = reg.cleanup_paths.clone();
                match write_json_line(
                    ws,
                    &DaemonRequest::RegisterCleanupPaths {
                        session_id: sid.to_string(),
                        cleanup_paths: paths,
                    },
                ) {
                    Ok(()) => {
                        owns_cleanup = true;
                        if !matches!(
                            read_json_line::<DaemonResponse>(rd),
                            Ok(Some(DaemonResponse::Ack))
                        ) {
                            desynced = true;
                        }
                    }
                    Err(_) => {
                        desynced = true;
                    }
                }
            }
            if !desynced && let Some(pgid) = reg.child_pgid {
                match write_json_line(
                    ws,
                    &DaemonRequest::UpdateChildPgid {
                        session_id: sid.to_string(),
                        child_pgid: pgid,
                    },
                ) {
                    Ok(()) => {
                        owns_cleanup = true;
                        if !matches!(
                            read_json_line::<DaemonResponse>(rd),
                            Ok(Some(DaemonResponse::Ack))
                        ) {
                            desynced = true;
                        }
                    }
                    Err(_) => {
                        desynced = true;
                    }
                }
            }
            (owns_cleanup, desynced)
        };

        if supports_update_lease {
            let reconnect_reason = if self.stream_desynced {
                Some("previous live UpdateLease timed out".to_string())
            } else {
                match self.send_and_expect_ack(&DaemonRequest::UpdateLease {
                    session_id: self.session_id.clone(),
                    lease_id: lease_id.clone(),
                }) {
                    Ok(()) => return Ok(()),
                    Err(first_err) if is_timeout(&first_err) => {
                        self.stream_desynced = true;
                        return Err(first_err);
                    }
                    Err(first_err) => {
                        // R9 P2-02: The live stream broke (daemon may have been
                        // replaced/restarted with a different version); if our
                        // capability came from an earlier cached probe, invalidate
                        // and re-probe live `Status`!
                        old_stream_died = true;
                        if was_cached_capability {
                            self.cached_supports_update_lease = None;
                            supports_update_lease =
                                self.query_live_daemon_supports_update_lease()?;
                        }
                        if supports_update_lease {
                            Some(first_err.to_string())
                        } else {
                            None
                        }
                    }
                }
            };
            if let Some(first_err) = reconnect_reason {
                // Existing stream broke or desynced against a modern daemon:
                // reconnect cleanly with a two-phase lease-free AND cleanup-free
                // registration (R8 P2-01: never clone `cleanup_paths`/`child_pgid`
                // onto an unconfirmed candidate stream!), then bind `lease_id` via
                // `UpdateLease`. On ANY Phase-1 or Phase-2 timeout/error, disarm &
                // park BOTH socket halves so teardown never touches active state!
                let mut new_reg = self.registration.clone();
                new_reg.session_id = format!("sess-{}", uuid::Uuid::new_v4().simple());
                new_reg.lease_id = None;
                new_reg.child_pgid = None;
                new_reg.cleanup_paths.clear();
                let mut new_write = UnixStream::connect(&self.socket_path).map_err(|e| {
                    BerthError::Transport(format!(
                        "update_lease failed ({first_err}) and supervisor reconnect failed: {e}"
                    ))
                })?;
                let timeout = self.io_timeout();
                let _ = new_write.set_read_timeout(Some(timeout));
                let _ = new_write.set_write_timeout(Some(timeout));
                let new_read_stream = new_write
                    .try_clone()
                    .map_err(|e| BerthError::Io(format!("clone daemon stream: {e}")))?;
                let mut new_reader = BufReader::new(new_read_stream);
                let expected_id = new_reg.session_id.clone();
                if let Err(write_err) =
                    write_json_line(&mut new_write, &DaemonRequest::RegisterSession(new_reg))
                {
                    self.disarm_candidate_stream(new_write, new_reader, expected_id);
                    return Err(write_err);
                }
                let new_sid = match read_json_line::<DaemonResponse>(&mut new_reader) {
                    Ok(Some(DaemonResponse::RegisterAck { session_id })) => {
                        if session_id.is_empty() {
                            expected_id
                        } else {
                            session_id
                        }
                    }
                    Ok(other) => {
                        self.disarm_candidate_stream(new_write, new_reader, expected_id);
                        return Err(BerthError::Transport(format!(
                            "update_lease failed ({first_err}) and fallback lease-free RegisterSession failed: {other:?}"
                        )));
                    }
                    Err(read_err) => {
                        // R8 P2-01: Park & disarm candidate on Phase-1 RegisterAck
                        // timeout/error instead of dropping socket halves!
                        self.disarm_candidate_stream(new_write, new_reader, expected_id);
                        return Err(read_err);
                    }
                };
                if let Err(write_err) = write_json_line(
                    &mut new_write,
                    &DaemonRequest::UpdateLease {
                        session_id: new_sid.clone(),
                        lease_id: lease_id.clone(),
                    },
                ) {
                    self.disarm_candidate_stream(new_write, new_reader, new_sid);
                    return Err(write_err);
                }
                match read_json_line::<DaemonResponse>(&mut new_reader) {
                    Ok(Some(DaemonResponse::Ack)) => {
                        let (restored_cleanup, cleanup_desynced) = if old_stream_died {
                            restore_cleanup_on_confirmed_stream(
                                &mut new_write,
                                &mut new_reader,
                                &new_sid,
                                &self.registration,
                            )
                        } else {
                            (false, false)
                        };
                        self.swap_to_replacement_stream(
                            new_write,
                            new_reader,
                            new_sid,
                            restored_cleanup,
                        );
                        if cleanup_desynced {
                            self.stream_desynced = true;
                        }
                        return Ok(());
                    }
                    Ok(other) => {
                        self.disarm_candidate_stream(new_write, new_reader, new_sid);
                        // R10-P2-04: If a legacy daemon replaced a modern daemon
                        // while `stream_desynced` was set, re-probe live `Status`
                        // and seamlessly fall through to legacy replacement!
                        self.cached_supports_update_lease = None;
                        if matches!(self.query_live_daemon_supports_update_lease(), Ok(false)) {
                            old_stream_died = true;
                        } else {
                            return Err(BerthError::Transport(format!(
                                "fallback UpdateLease on replacement stream failed: {other:?}"
                            )));
                        }
                    }
                    Err(read_err) => {
                        // R5 P1-05 / R6 P1-03: Queue `MarkLeaseReleased` AND keep
                        // reader open until daemon EOF so teardown NEVER releases
                        // the active replacement lease!
                        self.disarm_candidate_stream(new_write, new_reader, new_sid);
                        if !is_timeout(&read_err) {
                            self.cached_supports_update_lease = None;
                            if matches!(self.query_live_daemon_supports_update_lease(), Ok(false)) {
                                old_stream_died = true;
                            } else {
                                return Err(read_err);
                            }
                        } else {
                            return Err(read_err);
                        }
                    }
                }
            }
        }

        // R5 P2-07 / R6 P1-03 / R6 P2-05 / R8 P2-02: Legacy pre-8.14.0 daemon
        // (does not advertise `"update_lease"`).
        // When the initial cleanup anchor is still alive on this daemon, replacement
        // registrations carry `lease_id` ONLY so subsequent replacements retire
        // previous lease-only streams immediately (O(1) sessions!). If the previous
        // daemon actually crashed/restarted (`old_stream_died`), restore cleanup
        // ownership after `RegisterAck` succeeds (R10-P2-05).
        let mut new_reg = self.registration.clone();
        new_reg.session_id = format!("sess-{}", uuid::Uuid::new_v4().simple());
        new_reg.lease_id = Some(lease_id);
        new_reg.child_pgid = None;
        new_reg.cleanup_paths.clear();
        let expected_id = new_reg.session_id.clone();
        let mut new_write = UnixStream::connect(&self.socket_path).map_err(|e| {
            BerthError::Transport(format!(
                "connect legacy supervisor daemon for lease replacement: {e}"
            ))
        })?;
        let timeout = self.io_timeout();
        let _ = new_write.set_read_timeout(Some(timeout));
        let _ = new_write.set_write_timeout(Some(timeout));
        let new_read_stream = new_write
            .try_clone()
            .map_err(|e| BerthError::Io(format!("clone legacy daemon stream: {e}")))?;
        let mut new_reader = BufReader::new(new_read_stream);
        if let Err(write_err) =
            write_json_line(&mut new_write, &DaemonRequest::RegisterSession(new_reg))
        {
            self.disarm_candidate_stream(new_write, new_reader, expected_id);
            return Err(write_err);
        }
        match read_json_line::<DaemonResponse>(&mut new_reader) {
            Ok(Some(DaemonResponse::RegisterAck { session_id })) => {
                let new_sid = if session_id.is_empty() {
                    expected_id
                } else {
                    session_id
                };
                let (restored_cleanup, cleanup_desynced) = if old_stream_died {
                    restore_cleanup_on_confirmed_stream(
                        &mut new_write,
                        &mut new_reader,
                        &new_sid,
                        &self.registration,
                    )
                } else {
                    (false, false)
                };
                self.swap_to_replacement_stream(new_write, new_reader, new_sid, restored_cleanup);
                if cleanup_desynced {
                    self.stream_desynced = true;
                }
                Ok(())
            }
            Ok(other) => {
                self.disarm_candidate_stream(new_write, new_reader, expected_id);
                Err(BerthError::Transport(format!(
                    "legacy supervisor daemon rejected replacement RegisterSession: {other:?}"
                )))
            }
            Err(read_err) => {
                self.disarm_candidate_stream(new_write, new_reader, expected_id);
                Err(read_err)
            }
        }
    }

    fn swap_to_replacement_stream(
        &mut self,
        new_write: UnixStream,
        new_reader: BufReader<UnixStream>,
        new_sid: String,
        new_owns_cleanup: bool,
    ) {
        // R6 P2-05 / R7 P2-01 / R8 P2-02:
        // - If the old stream holds `cleanup_paths` or `child_pgid`
        //   (`self.stream_owns_cleanup == true`), send `MarkLeaseReleased` ONLY
        //   and park BOTH halves open until `finish_cleanly()` so teardown never
        //   prematurely deletes active rebind dirs or signals `child_pgid`.
        // - If the old stream was a lease-only replacement (`!self.stream_owns_cleanup`),
        //   retire it immediately via `MarkLeaseReleased` + `SessionEnd` so repeated
        //   renewals stay strictly O(1) in daemon session count!
        if let (Some(mut old_stream), Some(old_reader)) =
            (self.write_stream.take(), self.reader.take())
        {
            let _ = write_json_line(
                &mut old_stream,
                &DaemonRequest::MarkLeaseReleased {
                    session_id: self.session_id.clone(),
                },
            );
            if self.stream_owns_cleanup {
                self.parked_streams
                    .push((old_stream, old_reader, self.session_id.clone()));
            } else {
                let _ = write_json_line(
                    &mut old_stream,
                    &DaemonRequest::SessionEnd {
                        session_id: self.session_id.clone(),
                    },
                );
                let _ = old_stream.shutdown(Shutdown::Write);
            }
        } else {
            self.write_stream.take();
            self.reader.take();
        }
        self.write_stream = Some(new_write);
        self.reader = Some(new_reader);
        self.session_id = new_sid;
        self.stream_owns_cleanup = new_owns_cleanup;
        self.stream_desynced = false;
        self.finished = false;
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
        self.disarmed_candidates.clear();
        for (mut parked, _reader, parked_sid) in self.parked_streams.drain(..) {
            let _ = write_json_line(
                &mut parked,
                &DaemonRequest::MarkLeaseReleased {
                    session_id: parked_sid.clone(),
                },
            );
            let _ = write_json_line(
                &mut parked,
                &DaemonRequest::SessionEnd {
                    session_id: parked_sid,
                },
            );
            let _ = parked.shutdown(Shutdown::Write);
        }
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

    let _child = cmd
        .spawn()
        .map_err(|e| BerthError::Io(format!("spawn berth __daemon ({}): {e}", bh_exe.display())))?;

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
    let _sigterm = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))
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

    /// Guarded registration stub for non-Unix hosts.
    pub fn register_session_guarded(
        &self,
        reg: SessionRegistration,
    ) -> Result<DaemonSessionHandle, (BerthError, Option<DisarmedDaemonRegistration>)> {
        let _ = reg;
        Err((unix_daemon_unavailable(), None))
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

    /// Updates the session's active Berth Central lease ID after lease reacquisition.
    pub fn update_lease(&mut self, lease_id: String) -> Result<(), BerthError> {
        let _ = lease_id;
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
            protocol_features: vec!["update_lease".to_string()],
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
        | DaemonRequest::UpdateLease { .. }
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
        // Client never received RegisterAck. ONLY run crash teardown if the
        // registering CLI PID actually died; if it is still alive (e.g. timed
        // out waiting for a slow daemon), drop the unacknowledged registration
        // WITHOUT releasing its active lease!
        if let Some(removed) = remove_session(&state, &session_id)
            && !is_client_pid_alive(removed.berth_pid)
        {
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
                DaemonRequest::UpdateLease {
                    session_id: req_id,
                    lease_id,
                } => {
                    if req_id != session_id {
                        let _ = write_json_line(
                            write_stream,
                            &DaemonResponse::Error {
                                message: "session_id mismatch on UpdateLease".into(),
                            },
                        );
                        continue;
                    }
                    if let Ok(mut guard) = state.sessions.lock()
                        && let Some(s) = guard.get_mut(&session_id)
                    {
                        s.lease_id = Some(lease_id);
                        s.lease_released = false;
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
fn is_client_pid_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 1 {
        return false;
    }
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None) {
        Ok(()) | Err(nix::errno::Errno::EPERM) => true,
        Err(_) => false,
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
                    cleaned_leases.cleaned_leases.fetch_add(1, Ordering::AcqRel);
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
                BerthError::Io(format!("create private directory {}: {e}", dir.display()))
            })?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| BerthError::Io(format!("chmod 0700 on directory {}: {e}", dir.display())))?;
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

        handle.mark_lease_released().expect("mark lease released");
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
        let handle =
            thread::spawn(move || run_daemon_server(dir_clone, 1, shut_clone, Some(ready_tx)));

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
        assert!(
            handle.is_finished(),
            "daemon did not auto-exit after idle grace"
        );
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

    #[test]
    fn r4_p1_09_legacy_daemon_migrates_supervision_without_sending_unknown_update_lease() {
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = daemon_socket_path(tmp.path());
        let listener = UnixListener::bind(&sock_path).unwrap();

        let saw_update_lease = Arc::new(AtomicBool::new(false));
        let saw_replacement_reg = Arc::new(AtomicBool::new(false));
        let saw_old_clean_retire = Arc::new(AtomicBool::new(false));
        let saw_upd_srv = Arc::clone(&saw_update_lease);
        let saw_repl_srv = Arc::clone(&saw_replacement_reg);
        let saw_retire_srv = Arc::clone(&saw_old_clean_retire);

        let server = thread::spawn(move || {
            // Model the ACTUAL `87434fb` legacy daemon: `Status` has empty
            // `protocol_features`, and unknown `UpdateLease` would fail deserialization!
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let _reg1: DaemonRequest = read_json_line(&mut r1).unwrap().unwrap();
            write_json_line(
                &mut s1,
                &DaemonResponse::RegisterAck {
                    session_id: "sess-init".into(),
                },
            )
            .unwrap();

            // Client probes `Status` on a separate short-lived connection BEFORE
            // attempting `UpdateLease`!
            let (mut s_probe, _) = listener.accept().unwrap();
            let mut r_probe = BufReader::new(s_probe.try_clone().unwrap());
            let req_probe: DaemonRequest = read_json_line(&mut r_probe).unwrap().unwrap();
            match req_probe {
                DaemonRequest::Status => {
                    write_json_line(
                        &mut s_probe,
                        &DaemonResponse::Status(DaemonStatus {
                            pid: 1,
                            started_at_unix: 1,
                            uptime_secs: 1,
                            active_sessions: Vec::new(),
                            cleaned_orphans: 0,
                            cleaned_leases: 0,
                            protocol_features: Vec::new(),
                        }),
                    )
                    .unwrap();
                }
                DaemonRequest::UpdateLease { .. } => {
                    saw_upd_srv.store(true, Ordering::SeqCst);
                    return;
                }
                _ => return,
            }
            drop(r_probe);
            drop(s_probe);

            // Connection 2: lease-only replacement `RegisterSession` (cleanup_paths
            // remain anchored on parked s1 so subsequent replacements retire O(1)!).
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            if let Some(DaemonRequest::RegisterSession(reg2)) = read_json_line(&mut r2).unwrap() {
                if reg2.lease_id.as_deref() == Some("lease-replacement")
                    && reg2.cleanup_paths.is_empty()
                {
                    saw_repl_srv.store(true, Ordering::SeqCst);
                }
                write_json_line(
                    &mut s2,
                    &DaemonResponse::RegisterAck {
                        session_id: reg2.session_id,
                    },
                )
                .unwrap();
            }

            // Old connection 1 (cleanup anchor) receives MarkLeaseReleased ONLY (stays open!).
            let m1: Option<DaemonRequest> = read_json_line(&mut r1).ok().flatten();
            assert!(matches!(m1, Some(DaemonRequest::MarkLeaseReleased { .. })));

            // Connection 3: second legacy replacement (`lease-replacement-2`) uses CACHED
            // capability (NO second Status probe!) and IMMEDIATELY retires lease-only s2!
            let (mut s3, _) = listener.accept().unwrap();
            let mut r3 = BufReader::new(s3.try_clone().unwrap());
            if let Some(DaemonRequest::RegisterSession(reg3)) = read_json_line(&mut r3).unwrap() {
                assert_eq!(reg3.lease_id.as_deref(), Some("lease-replacement-2"));
                assert!(reg3.cleanup_paths.is_empty());
                write_json_line(
                    &mut s3,
                    &DaemonResponse::RegisterAck {
                        session_id: reg3.session_id,
                    },
                )
                .unwrap();
            }
            // Lease-only s2 MUST retire immediately (O(1) active sessions)!
            assert!(matches!(
                read_json_line::<DaemonRequest>(&mut r2).ok().flatten(),
                Some(DaemonRequest::MarkLeaseReleased { .. })
            ));
            assert!(matches!(
                read_json_line::<DaemonRequest>(&mut r2).ok().flatten(),
                Some(DaemonRequest::SessionEnd { .. })
            ));

            // Hold s3 until client finishes cleanly (confirming s1 stayed parked open!).
            if let Ok(Some(DaemonRequest::SessionEnd { .. })) = read_json_line(&mut r3) {
                let _ = write_json_line(&mut s3, &DaemonResponse::Ack);
            }
            // After s3 ended, parked cleanup anchor s1 receives final disarm + SessionEnd!
            let after1: Option<DaemonRequest> = read_json_line(&mut r1).ok().flatten();
            let after2: Option<DaemonRequest> = read_json_line(&mut r1).ok().flatten();
            if matches!(after1, Some(DaemonRequest::MarkLeaseReleased { .. }))
                && matches!(after2, Some(DaemonRequest::SessionEnd { .. }))
            {
                saw_retire_srv.store(true, Ordering::SeqCst);
            }
        });

        let client = DaemonClient::connect(tmp.path()).expect("connect mock legacy daemon");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-init".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some("lease-old".into()),
                central_base_url: Some("https://central.invalid".into()),
                bearer_token: Some("tok-1".into()),
                cleanup_paths: vec![PathBuf::from("/tmp/cleanup-1")],
            })
            .expect("initial register");

        handle
            .update_lease("lease-replacement".into())
            .expect("1st legacy 87434fb replacement must migrate supervision seamlessly");
        handle
            .update_lease("lease-replacement-2".into())
            .expect("2nd legacy 87434fb replacement must reuse cached probe and retire s2 O(1)");
        handle.finish_cleanly().expect("finish cleanly");
        server.join().unwrap();

        assert!(
            !saw_update_lease.load(Ordering::SeqCst),
            "MUST NEVER send unsupported UpdateLease to a legacy 87434fb daemon"
        );
        assert!(
            saw_replacement_reg.load(Ordering::SeqCst),
            "legacy daemon MUST receive replacement RegisterSession preserving lease_id and cleanup_paths"
        );
        assert!(
            saw_old_clean_retire.load(Ordering::SeqCst),
            "old stream MUST be cleanly retired via MarkLeaseReleased + SessionEnd"
        );
    }

    #[test]
    fn r5_p1_05_fallback_update_lease_ack_timeout_disarms_before_close_never_releasing_lease() {
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = daemon_socket_path(tmp.path());
        let listener = UnixListener::bind(&sock_path).unwrap();

        let disarmed_before_eof = Arc::new(AtomicBool::new(false));
        let disarmed_srv = Arc::clone(&disarmed_before_eof);

        let server = thread::spawn(move || {
            // Connection 1: initial registration, responds to Status advertising
            // `update_lease`, then closes on `UpdateLease` to force fallback reconnect!
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let _reg1: DaemonRequest = read_json_line(&mut r1).unwrap().unwrap();
            write_json_line(
                &mut s1,
                &DaemonResponse::RegisterAck {
                    session_id: "sess-init".into(),
                },
            )
            .unwrap();
            // Isolated Status probe connection advertising `update_lease`.
            let (mut s_probe, _) = listener.accept().unwrap();
            let mut r_probe = BufReader::new(s_probe.try_clone().unwrap());
            let _st: DaemonRequest = read_json_line(&mut r_probe).unwrap().unwrap();
            write_json_line(
                &mut s_probe,
                &DaemonResponse::Status(DaemonStatus {
                    pid: 1,
                    started_at_unix: 1,
                    uptime_secs: 1,
                    active_sessions: Vec::new(),
                    cleaned_orphans: 0,
                    cleaned_leases: 0,
                    protocol_features: vec!["update_lease".to_string()],
                }),
            )
            .unwrap();
            drop(r_probe);
            drop(s_probe);
            let _upd1: DaemonRequest = read_json_line(&mut r1).unwrap().unwrap();
            drop(r1);
            drop(s1); // simulate stream break -> forces two-phase fallback!

            // Connection 2: modern daemon accepts Phase 1 lease-free RegisterSession,
            // receives Phase 2 UpdateLease(replacement), stores it, and DELAYS Ack past
            // the client's read timeout!
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let reg2 = match read_json_line::<DaemonRequest>(&mut r2).unwrap().unwrap() {
                DaemonRequest::RegisterSession(r) => r,
                _ => panic!("expected fallback RegisterSession"),
            };
            assert!(
                reg2.lease_id.is_none(),
                "Phase 1 fallback MUST register lease-free"
            );
            let sid2 = reg2.session_id.clone();
            write_json_line(
                &mut s2,
                &DaemonResponse::RegisterAck {
                    session_id: sid2.clone(),
                },
            )
            .unwrap();

            // Receive Phase 2 UpdateLease and intentionally stall longer than client timeout!
            let upd2 = read_json_line::<DaemonRequest>(&mut r2).unwrap().unwrap();
            assert!(matches!(
                upd2,
                DaemonRequest::UpdateLease {
                    ref lease_id,
                    ..
                } if lease_id == "lease-replacement"
            ));
            // Delayed Ack write MUST succeed (no EPIPE because client kept reader
            // parked!) AND MarkLeaseReleased MUST already be queued before EOF!
            thread::sleep(Duration::from_millis(250));
            let ack_ok = write_json_line(&mut s2, &DaemonResponse::Ack).is_ok();
            let after1: Option<DaemonRequest> = read_json_line(&mut r2).ok().flatten();
            if ack_ok
                && matches!(
                    after1,
                    Some(DaemonRequest::MarkLeaseReleased { ref session_id }) if session_id == &sid2
                )
            {
                disarmed_srv.store(true, Ordering::SeqCst);
            }
        });

        let client = DaemonClient::connect(tmp.path()).expect("connect mock modern daemon");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-init".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some("lease-old".into()),
                central_base_url: Some("https://central.invalid".into()),
                bearer_token: Some("tok-1".into()),
                cleanup_paths: Vec::new(),
            })
            .expect("initial register");
        handle.io_timeout_override = Some(Duration::from_millis(80));

        let err = handle
            .update_lease("lease-replacement".into())
            .expect_err("delayed Phase-2 Ack must time out cleanly");
        assert!(
            err.to_string().to_ascii_lowercase().contains("timed out")
                || err.to_string().to_ascii_lowercase().contains("would block")
                || err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("resource temporarily unavailable"),
            "expected timeout error, got: {err}"
        );
        // Wait while `handle` is still alive (keeping parked stream open!) so
        // server's delayed Ack write succeeds without EPIPE!
        server.join().unwrap();
        assert!(
            disarmed_before_eof.load(Ordering::SeqCst),
            "timed-out Phase-2 UpdateLease MUST keep reader parked and send MarkLeaseReleased so daemon never hits EPIPE or releases the active replacement lease"
        );
    }

    #[test]
    fn r6_p1_03_legacy_register_ack_timeout_keeps_socket_open_avoiding_epipe_teardown() {
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = daemon_socket_path(tmp.path());
        let listener = UnixListener::bind(&sock_path).unwrap();

        let ack_write_succeeded_and_disarmed = Arc::new(AtomicBool::new(false));
        let flag_srv = Arc::clone(&ack_write_succeeded_and_disarmed);

        let server = thread::spawn(move || {
            // Connection 1: legacy 87434fb daemon (empty protocol_features).
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let _reg1: DaemonRequest = read_json_line(&mut r1).unwrap().unwrap();
            write_json_line(
                &mut s1,
                &DaemonResponse::RegisterAck {
                    session_id: "sess-init".into(),
                },
            )
            .unwrap();
            // Isolated Status probe connection with empty `protocol_features` (legacy 87434fb).
            let (mut s_probe, _) = listener.accept().unwrap();
            let mut r_probe = BufReader::new(s_probe.try_clone().unwrap());
            let _st: DaemonRequest = read_json_line(&mut r_probe).unwrap().unwrap();
            write_json_line(
                &mut s_probe,
                &DaemonResponse::Status(DaemonStatus {
                    pid: 1,
                    started_at_unix: 1,
                    uptime_secs: 1,
                    active_sessions: Vec::new(),
                    cleaned_orphans: 0,
                    cleaned_leases: 0,
                    protocol_features: Vec::new(),
                }),
            )
            .unwrap();
            drop(r_probe);
            drop(s_probe);

            // Connection 2: legacy daemon delays RegisterAck PAST client timeout!
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let reg2 = match read_json_line::<DaemonRequest>(&mut r2).unwrap().unwrap() {
                DaemonRequest::RegisterSession(r) => r,
                _ => panic!("expected legacy RegisterSession"),
            };
            let sid2 = reg2.session_id.clone();
            thread::sleep(Duration::from_millis(250));
            // In 87434fb:1124-1136, if this write_json_line returned Err(EPIPE),
            // 87434fb would immediately teardown and release `lease-replacement`!
            let ack_ok = write_json_line(
                &mut s2,
                &DaemonResponse::RegisterAck {
                    session_id: sid2.clone(),
                },
            )
            .is_ok();
            let disarm: Option<DaemonRequest> = read_json_line(&mut r2).ok().flatten();
            if ack_ok
                && matches!(
                    disarm,
                    Some(DaemonRequest::MarkLeaseReleased { ref session_id }) if session_id == &sid2
                )
            {
                flag_srv.store(true, Ordering::SeqCst);
            }
        });

        let client = DaemonClient::connect(tmp.path()).expect("connect mock legacy daemon");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-init".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some("lease-old".into()),
                central_base_url: Some("https://central.invalid".into()),
                bearer_token: Some("tok-1".into()),
                cleanup_paths: Vec::new(),
            })
            .expect("initial register");
        handle.io_timeout_override = Some(Duration::from_millis(80));

        let err = handle
            .update_lease("lease-replacement".into())
            .expect_err("delayed legacy RegisterAck must time out cleanly");
        assert!(
            err.to_string().to_ascii_lowercase().contains("timed out")
                || err.to_string().to_ascii_lowercase().contains("would block")
                || err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("resource temporarily unavailable"),
            "expected timeout error, got: {err}"
        );
        // Keep `handle` alive while server writes delayed RegisterAck!
        server.join().unwrap();
        assert!(
            ack_write_succeeded_and_disarmed.load(Ordering::SeqCst),
            "legacy RegisterAck write MUST succeed without EPIPE and observe MarkLeaseReleased"
        );
    }

    #[test]
    fn r7_p2_01_live_update_lease_timeout_never_desyncs_or_tears_down_cleanup_paths() {
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = daemon_socket_path(tmp.path());
        let listener = UnixListener::bind(&sock_path).unwrap();

        let old_stream_stayed_parked_until_finish = Arc::new(AtomicBool::new(false));
        let flag_srv = Arc::clone(&old_stream_stayed_parked_until_finish);

        let server = thread::spawn(move || {
            // Connection 1: modern daemon registration.
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let _reg1: DaemonRequest = read_json_line(&mut r1).unwrap().unwrap();
            write_json_line(
                &mut s1,
                &DaemonResponse::RegisterAck {
                    session_id: "sess-1".into(),
                },
            )
            .unwrap();

            // Probe 1: isolated Status connection advertising `update_lease`.
            let (mut sp1, _) = listener.accept().unwrap();
            let mut rp1 = BufReader::new(sp1.try_clone().unwrap());
            assert!(matches!(
                read_json_line::<DaemonRequest>(&mut rp1).unwrap(),
                Some(DaemonRequest::Status)
            ));
            write_json_line(
                &mut sp1,
                &DaemonResponse::Status(DaemonStatus {
                    pid: 1,
                    started_at_unix: 1,
                    uptime_secs: 1,
                    active_sessions: Vec::new(),
                    cleaned_orphans: 0,
                    cleaned_leases: 0,
                    protocol_features: vec!["update_lease".to_string()],
                }),
            )
            .unwrap();
            drop(rp1);
            drop(sp1);

            // Live `UpdateLease` on s1 -> delay Ack PAST client timeout so s1 becomes desynced!
            assert!(matches!(
                read_json_line::<DaemonRequest>(&mut r1).unwrap(),
                Some(DaemonRequest::UpdateLease { .. })
            ));
            thread::sleep(Duration::from_millis(200));
            let _ = write_json_line(&mut s1, &DaemonResponse::Ack);

            // Connection 2: retry reuses CACHED `update_lease` capability (NO extra
            // Status probe!) and opens a clean two-phase lease-free/cleanup-free stream!
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let reg2 = match read_json_line::<DaemonRequest>(&mut r2).unwrap().unwrap() {
                DaemonRequest::RegisterSession(r) => r,
                _ => panic!("expected replacement RegisterSession"),
            };
            assert!(reg2.lease_id.is_none());
            assert!(reg2.cleanup_paths.is_empty());
            let sid2 = reg2.session_id.clone();
            write_json_line(
                &mut s2,
                &DaemonResponse::RegisterAck {
                    session_id: sid2.clone(),
                },
            )
            .unwrap();
            assert!(matches!(
                read_json_line::<DaemonRequest>(&mut r2).unwrap(),
                Some(DaemonRequest::UpdateLease { ref lease_id, .. }) if lease_id == "lease-2"
            ));
            write_json_line(&mut s2, &DaemonResponse::Ack).unwrap();

            // s1 MUST receive MarkLeaseReleased ONLY (NO premature SessionEnd!) while s2 runs!
            assert!(matches!(
                read_json_line::<DaemonRequest>(&mut r1).unwrap(),
                Some(DaemonRequest::MarkLeaseReleased { .. })
            ));
            // Only after s2 receives SessionEnd during finish_cleanly does s1 end!
            if let Ok(Some(DaemonRequest::SessionEnd { .. })) = read_json_line(&mut r2) {
                let _ = write_json_line(&mut s2, &DaemonResponse::Ack);
            }
            let a1 = read_json_line::<DaemonRequest>(&mut r1).ok().flatten();
            let a2 = read_json_line::<DaemonRequest>(&mut r1).ok().flatten();
            if matches!(a1, Some(DaemonRequest::MarkLeaseReleased { .. }))
                && matches!(a2, Some(DaemonRequest::SessionEnd { .. }))
            {
                flag_srv.store(true, Ordering::SeqCst);
            }
        });

        let client = DaemonClient::connect(tmp.path()).expect("connect mock modern daemon");
        let mut handle = client
            .register_session(SessionRegistration {
                session_id: "sess-1".into(),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some("lease-1".into()),
                central_base_url: Some("https://central.invalid".into()),
                bearer_token: Some("tok-1".into()),
                cleanup_paths: vec![PathBuf::from("/tmp/active-rebind-dir")],
            })
            .expect("initial register");
        handle.io_timeout_override = Some(Duration::from_millis(80));
        // Also configure read timeout on initial stream to trigger live UpdateLease timeout.
        handle
            .write_stream
            .as_mut()
            .unwrap()
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        handle
            .reader
            .as_mut()
            .unwrap()
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();

        // 1. Live UpdateLease times out -> marks stream_desynced = true.
        let err = handle
            .update_lease("lease-2".into())
            .expect_err("delayed live Ack must time out");
        assert!(
            err.to_string().to_ascii_lowercase().contains("timed out")
                || err.to_string().to_ascii_lowercase().contains("would block")
                || err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("resource temporarily unavailable")
        );

        // Give server time to write the delayed Ack onto s1.
        thread::sleep(Duration::from_millis(180));
        handle.io_timeout_override = Some(Duration::from_secs(2));

        // 2. Retry `update_lease("lease-2")` succeeds cleanly via isolated Status probe
        //    + two-phase replacement stream while keeping s1 parked until finish_cleanly!
        handle
            .update_lease("lease-2".into())
            .expect("retry after live UpdateLease timeout must succeed cleanly");
        handle.finish_cleanly().expect("finish cleanly");
        server.join().unwrap();

        assert!(
            old_stream_stayed_parked_until_finish.load(Ordering::SeqCst),
            "desynced modern old stream MUST remain parked without premature SessionEnd until finish_cleanly"
        );
    }

    #[test]
    fn r9_p1_09_initial_register_timeout_disarms_and_prevents_legacy_ack_write_epipe_teardown() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = daemon_socket_path(tmp.path());
        let listener = UnixListener::bind(&sock).unwrap();

        let rebind_dir = tmp.path().join("rebind-live");
        fs::create_dir_all(&rebind_dir).unwrap();
        let sentinel = rebind_dir.join("sentinel.json");
        fs::write(&sentinel, b"{\"active\":true}").unwrap();

        let ack_write_succeeded = Arc::new(AtomicBool::new(false));
        let mark_released_seen = Arc::new(AtomicBool::new(false));
        let clean_end_seen = Arc::new(AtomicBool::new(false));
        let ack_flag = Arc::clone(&ack_write_succeeded);
        let mark_flag = Arc::clone(&mark_released_seen);
        let end_flag = Arc::clone(&clean_end_seen);

        // Mock slow legacy `87434fb` daemon executing REAL cleanup-path removal on
        // `SessionEnd` (R10-P1-01): sleeps past client's initial RegisterAck timeout,
        // writes RegisterAck (MUST succeed without EPIPE!), processes queued
        // `MarkLeaseReleased` (MUST NOT receive `SessionEnd` yet while session runs!),
        // and removes `cleanup_paths` ONLY after `guard.finish_cleanly()` sends `SessionEnd`!
        let server = thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let reg = match read_json_line::<DaemonRequest>(&mut r1).unwrap().unwrap() {
                DaemonRequest::RegisterSession(r) => r,
                _ => panic!("expected RegisterSession"),
            };
            let sid = reg.session_id.clone();
            let cleanup_paths = reg.cleanup_paths.clone();
            // Sleep past client's 80ms timeout!
            thread::sleep(Duration::from_millis(160));
            if write_json_line(&mut s1, &DaemonResponse::RegisterAck { session_id: sid }).is_ok() {
                ack_flag.store(true, Ordering::SeqCst);
            } else {
                // Legacy 87434fb daemon would tear down + delete cleanup_paths here!
                for p in &cleanup_paths {
                    let _ = fs::remove_dir_all(p);
                }
                return;
            }
            loop {
                match read_json_line::<DaemonRequest>(&mut r1) {
                    Ok(Some(DaemonRequest::MarkLeaseReleased { .. })) => {
                        mark_flag.store(true, Ordering::SeqCst);
                        let _ = write_json_line(&mut s1, &DaemonResponse::Ack);
                    }
                    Ok(Some(DaemonRequest::SessionEnd { .. })) => {
                        end_flag.store(true, Ordering::SeqCst);
                        let _ = write_json_line(&mut s1, &DaemonResponse::Ack);
                        // Real daemon removes `cleanup_paths` on SessionEnd!
                        for p in &cleanup_paths {
                            let _ = fs::remove_dir_all(p);
                        }
                        break;
                    }
                    _ => break,
                }
            }
        });

        let client = DaemonClient::connect(tmp.path()).expect("connect mock slow legacy daemon");
        let (err, disarmed_guard) = client
            .register_session_guarded_with_timeout(
                SessionRegistration {
                    session_id: "sess-init-slow".into(),
                    berth_pid: std::process::id(),
                    child_pgid: None,
                    lease_id: Some("lease-live-1".into()),
                    central_base_url: Some("https://central.invalid".into()),
                    bearer_token: Some("tok-live-1".into()),
                    cleanup_paths: vec![rebind_dir.clone()],
                },
                Some(Duration::from_millis(80)),
            )
            .expect_err("delayed initial RegisterAck must time out");
        assert!(
            err.to_string().to_ascii_lowercase().contains("timed out")
                || err.to_string().to_ascii_lowercase().contains("would block")
                || err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("resource temporarily unavailable")
        );
        let guard = disarmed_guard.expect(
            "R9 P1-09: timed-out initial registration MUST return DisarmedDaemonRegistration guard",
        );

        // Wait until the slow legacy daemon delivers delayed RegisterAck AND processes
        // MarkLeaseReleased — while `guard` is still held by the live session!
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline && !mark_released_seen.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            ack_write_succeeded.load(Ordering::SeqCst),
            "slow legacy daemon's delayed RegisterAck write MUST succeed without EPIPE teardown"
        );
        assert!(
            mark_released_seen.load(Ordering::SeqCst),
            "slow legacy daemon MUST disarm live lease immediately via MarkLeaseReleased"
        );
        // R10-P1-01: Sentinel inside live `rebind_dir` MUST survive while session runs!
        thread::sleep(Duration::from_millis(80));
        assert!(
            !clean_end_seen.load(Ordering::SeqCst),
            "SessionEnd MUST be deferred until guard.finish_cleanly() for cleanup-owning registrations"
        );
        assert!(
            sentinel.is_file(),
            "R10-P1-01: live rebind_dir sentinel MUST survive delayed RegisterAck until guard retirement"
        );

        // Now retire guard cleanly at session exit -> SessionEnd runs cleanup cleanly!
        guard.finish_cleanly();
        server.join().unwrap();
        assert!(clean_end_seen.load(Ordering::SeqCst));
        assert!(
            !sentinel.exists(),
            "cleanup_paths removed cleanly only after guard.finish_cleanly()"
        );
    }
}
