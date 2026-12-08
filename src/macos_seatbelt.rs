//! macOS Seatbelt (`sandbox-exec`) SBPL policy generator and safe-Rust PTY launcher.
//!
//! Security & empirically verified macOS 27.0.1 Seatbelt semantics:
//! 1. **Loopback-only TCP allowlist**: Seatbelt `(remote ip ...)` / `(remote tcp ...)` only
//!    accepts `"localhost"` or `"*"` — NEVER emit `"127.0.0.1:PORT"`.
//!    - Strict mode (`allow_localhost == false`): `(deny network*)` followed by explicit
//!      `(allow network-outbound (remote tcp "localhost:<port>"))` for ONLY the session's
//!      `shim_port` and `proxy_port`. All other loopback ports and ALL external IPs fail
//!      with `EPERM (errno=1)`.
//!    - Localhost dev mode (`allow_localhost == true`): permits `localhost:*` TCP bind/inbound/
//!      outbound, followed immediately by `(deny network-outbound (remote tcp "localhost:<nfs_port>"))`
//!      so the sandboxed agent can NEVER talk directly to Berth's internal NFSv3 loopback server.
//! 2. **Host filesystem isolation**: Denies `file-read*` and `file-write*` on the user's real home
//!    (including `/private<real_home>` and `/System/Volumes/Data<real_home>` when under `/Users/`),
//!    Berth config/state directories, and the shared cages root `/Users/Shared/.berth`, then
//!    re-allows ONLY this session's `account_cage_dir`.
//! 3. **Process-group lifecycle containment**: Spawns `/usr/bin/sandbox-exec` in a dedicated
//!    process group (`CommandExt::process_group(0)` — 100% safe Rust under `#![forbid(unsafe_code)]`)
//!    and reports `child_pgid` immediately via `on_child_pgid` so `berth __daemon` (and our own
//!    clean-exit teardown) guarantees zero orphaned `codex app-server`, MCP servers, or background
//!    network helpers after `bh` exits.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use crate::berth::BerthError;
use crate::projection::{MACOS_CAGES_ROOT, ProjectionTable};

/// Shared Berth cage root directory on macOS (`/Users/Shared/.berth`).
const MACOS_SHARED_BERTH_ROOT: &str = "/Users/Shared/.berth";

/// Host-only subdirectory under `berth_state_dir` holding ephemeral Seatbelt `.sb` profiles.
/// Because `berth_state_dir` is denied in the Seatbelt policy, sandboxed children can NEVER
/// read or tamper with the `.sb` profile file (while `/usr/bin/sandbox-exec` reads it before
/// entering the sandbox).
#[cfg(all(unix, any(target_os = "macos", test)))]
const SEATBELT_PROFILES_SUBDIR: &str = "sb-profiles";

/// Parameters controlling the generated macOS Seatbelt SBPL profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsSeatbeltSpec {
    pub real_home: PathBuf,
    pub virtual_home: PathBuf,
    pub account_cage_dir: PathBuf,
    pub berth_config_dir: PathBuf,
    pub berth_state_dir: PathBuf,
    pub shim_port: u16,
    pub proxy_port: u16,
    pub nfs_port: u16,
    pub allow_localhost: bool,
    pub deny_security_server: bool,
}

/// Request to execute a command under macOS Seatbelt with optional interactive PTY proxy
/// and bracketed-paste path projection.
pub struct MacOsLaunchRequest<'a> {
    pub seatbelt: &'a MacOsSeatbeltSpec,
    pub program: &'a Path,
    pub args: &'a [String],
    pub cwd: &'a Path,
    pub env_set: &'a [(String, String)],
    pub env_remove: &'a [String],
    pub projection: &'a ProjectionTable,
    pub on_child_pgid: Option<Box<dyn FnOnce(i32) + Send + 'a>>,
}

/// Validates and escapes a filesystem path for embedding inside an SBPL `"..."` string literal.
///
/// Rejects empty paths, non-UTF-8 paths, NUL bytes, and any ASCII/Unicode control characters.
/// Strips redundant trailing slashes (except `"/"`) and escapes `\` and `"`.
fn normalize_and_escape_sbpl_path(path: &Path, label: &str) -> Result<(String, String), BerthError> {
    let raw = path.to_str().ok_or_else(|| {
        BerthError::InvalidArgument(format!("seatbelt {label} path is not valid UTF-8"))
    })?;
    if raw.is_empty() {
        return Err(BerthError::InvalidArgument(format!(
            "seatbelt {label} path must not be empty"
        )));
    }
    for ch in raw.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(BerthError::InvalidArgument(format!(
                "seatbelt {label} path contains forbidden control character (U+{:04X})",
                ch as u32
            )));
        }
    }
    let normalized = if raw.len() > 1 {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    } else {
        raw
    };
    let escaped = escape_sbpl_string(normalized);
    Ok((normalized.to_string(), escaped))
}

/// Escapes `\` and `"` for an SBPL quoted string literal.
fn escape_sbpl_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn push_deny_subpath(out: &mut String, escaped_path: &str) {
    let _ = writeln!(out, "(deny file-read* file-write* (subpath \"{escaped_path}\"))");
}

fn push_allow_subpath(out: &mut String, escaped_path: &str) {
    let _ = writeln!(out, "(allow file-read* file-write* (subpath \"{escaped_path}\"))");
}

/// Builds a verified macOS Seatbelt SBPL `(version 1)` profile from `spec`.
///
/// Rule ordering relies on SBPL last-match-wins evaluation:
/// - `(allow default)` establishes baseline macOS runtime permissions.
/// - `(deny network*)` blocks all sockets, then allows ONLY the scoped loopback TCP rules
///   (and always denies `localhost:<nfs_port>` last when `nfs_port > 0`).
/// - Host home, Berth config/state, and `/Users/Shared/.berth` are denied, then ONLY
///   `account_cage_dir` is re-allowed.
/// - `(deny system-privilege)` and optional `com.apple.SecurityServer` Mach lookup deny are applied.
pub fn build_seatbelt_profile(spec: &MacOsSeatbeltSpec) -> Result<String, BerthError> {
    let (real_home_norm, real_home_esc) =
        normalize_and_escape_sbpl_path(&spec.real_home, "real_home")?;
    let (_virtual_home_norm, _virtual_home_esc) =
        normalize_and_escape_sbpl_path(&spec.virtual_home, "virtual_home")?;
    let (cage_norm, cage_esc) =
        normalize_and_escape_sbpl_path(&spec.account_cage_dir, "account_cage_dir")?;
    let (config_norm, config_esc) =
        normalize_and_escape_sbpl_path(&spec.berth_config_dir, "berth_config_dir")?;
    let (state_norm, state_esc) =
        normalize_and_escape_sbpl_path(&spec.berth_state_dir, "berth_state_dir")?;

    if spec.nfs_port != 0 && (spec.nfs_port == spec.shim_port || spec.nfs_port == spec.proxy_port) {
        return Err(BerthError::InvalidArgument(format!(
            "seatbelt nfs_port ({}) must not collide with shim_port ({}) or proxy_port ({})",
            spec.nfs_port, spec.shim_port, spec.proxy_port
        )));
    }

    let mut sbpl = String::with_capacity(1024);
    sbpl.push_str("(version 1)\n");
    sbpl.push_str("(allow default)\n\n");

    // 1. Network isolation (NEVER emit "127.0.0.1" — macOS Seatbelt requires "localhost").
    sbpl.push_str(";; Network isolation\n");
    sbpl.push_str("(deny network*)\n");
    if spec.allow_localhost {
        sbpl.push_str("(allow network-bind (local tcp \"localhost:*\"))\n");
        sbpl.push_str("(allow network-inbound (local tcp \"localhost:*\"))\n");
        sbpl.push_str("(allow network-outbound (remote tcp \"localhost:*\"))\n");
        if spec.nfs_port != 0 {
            let _ = writeln!(
                sbpl,
                "(deny network-outbound (remote tcp \"localhost:{}\"))",
                spec.nfs_port
            );
        }
    } else {
        if spec.shim_port != 0 {
            let _ = writeln!(
                sbpl,
                "(allow network-outbound (remote tcp \"localhost:{}\"))",
                spec.shim_port
            );
        }
        if spec.proxy_port != 0 && spec.proxy_port != spec.shim_port {
            let _ = writeln!(
                sbpl,
                "(allow network-outbound (remote tcp \"localhost:{}\"))",
                spec.proxy_port
            );
        }
        if spec.nfs_port != 0 {
            let _ = writeln!(
                sbpl,
                "(deny network-outbound (remote tcp \"localhost:{}\"))",
                spec.nfs_port
            );
        }
    }

    // 2. Host filesystem isolation.
    sbpl.push_str("\n;; Host filesystem isolation\n");
    push_deny_subpath(&mut sbpl, &real_home_esc);
    if real_home_norm.starts_with("/Users/") {
        let priv_home = escape_sbpl_string(&format!("/private{real_home_norm}"));
        let data_home = escape_sbpl_string(&format!("/System/Volumes/Data{real_home_norm}"));
        push_deny_subpath(&mut sbpl, &priv_home);
        push_deny_subpath(&mut sbpl, &data_home);
    }

    push_deny_subpath(&mut sbpl, &config_esc);
    if config_norm.starts_with("/Users/")
        || config_norm.starts_with("/var/")
        || config_norm.starts_with("/tmp/")
    {
        let priv_cfg = escape_sbpl_string(&format!("/private{config_norm}"));
        push_deny_subpath(&mut sbpl, &priv_cfg);
    }

    push_deny_subpath(&mut sbpl, &state_esc);
    if state_norm.starts_with("/Users/")
        || state_norm.starts_with("/var/")
        || state_norm.starts_with("/tmp/")
    {
        let priv_state = escape_sbpl_string(&format!("/private{state_norm}"));
        push_deny_subpath(&mut sbpl, &priv_state);
    }

    // Deny shared Berth cage root (isolating sibling accounts), then re-allow ONLY this account's cage.
    push_deny_subpath(&mut sbpl, MACOS_SHARED_BERTH_ROOT);
    push_deny_subpath(&mut sbpl, &format!("/private{MACOS_SHARED_BERTH_ROOT}"));
    push_deny_subpath(
        &mut sbpl,
        &format!("/System/Volumes/Data{MACOS_SHARED_BERTH_ROOT}"),
    );
    let cages_root = MACOS_CAGES_ROOT.trim_end_matches('/');
    if !cages_root.is_empty()
        && cages_root != MACOS_SHARED_BERTH_ROOT
        && !cages_root.starts_with(&format!("{MACOS_SHARED_BERTH_ROOT}/"))
    {
        let cages_root_esc = escape_sbpl_string(cages_root);
        push_deny_subpath(&mut sbpl, &cages_root_esc);
    }
    // Allow ONLY `lstat`/`getattrlist` metadata traversal on the fixed ancestor directories so
    // `realpath()` / `std::fs::canonicalize()` on `<account_cage_dir>/.codex` succeeds without
    // permitting directory listing (`file-read-data`) of sibling account cages!
    let cages_parent = format!("{MACOS_SHARED_BERTH_ROOT}/c");
    for ancestor in [
        MACOS_SHARED_BERTH_ROOT.to_string(),
        cages_parent.clone(),
        format!("/private{MACOS_SHARED_BERTH_ROOT}"),
        format!("/private{cages_parent}"),
        format!("/System/Volumes/Data{MACOS_SHARED_BERTH_ROOT}"),
        format!("/System/Volumes/Data{cages_parent}"),
    ] {
        let _ = writeln!(
            sbpl,
            "(allow file-read-metadata (literal \"{}\"))",
            escape_sbpl_string(&ancestor)
        );
    }
    push_allow_subpath(&mut sbpl, &cage_esc);
    if cage_norm.starts_with("/Users/") {
        let priv_cage = escape_sbpl_string(&format!("/private{cage_norm}"));
        let data_cage = escape_sbpl_string(&format!("/System/Volumes/Data{cage_norm}"));
        push_allow_subpath(&mut sbpl, &priv_cage);
        push_allow_subpath(&mut sbpl, &data_cage);
    }

    // 3. Privilege & Keychain isolation.
    sbpl.push_str("\n;; Privilege isolation\n");
    sbpl.push_str("(deny system-privilege)\n");
    if spec.deny_security_server {
        sbpl.push_str("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))\n");
    }

    Ok(sbpl)
}

/// Launches `req.program` inside macOS Seatbelt (`/usr/bin/sandbox-exec`) in a dedicated process
/// group, with a safe-Rust PTY proxy when stdin/stdout are terminals.
///
/// On non-macOS hosts, always returns `Err(BerthError::StrictIsolationUnavailable(_))`.
#[cfg(not(target_os = "macos"))]
pub fn launch_in_macos_seatbelt(req: MacOsLaunchRequest<'_>) -> Result<ExitStatus, BerthError> {
    let _ = req;
    Err(BerthError::StrictIsolationUnavailable(
        "macOS Seatbelt launcher is only available on macOS".into(),
    ))
}

#[cfg(target_os = "macos")]
pub fn launch_in_macos_seatbelt(req: MacOsLaunchRequest<'_>) -> Result<ExitStatus, BerthError> {
    use std::io::IsTerminal as _;
    use std::os::unix::process::CommandExt as _;
    use std::process::Command;

    let profile = build_seatbelt_profile(req.seatbelt)?;

    // Write the SBPL profile to a host-only 0600 temp file under `<berth_state_dir>/sb-profiles/`
    // (0700, denied inside the Seatbelt policy itself) so neither `ps` command lines nor
    // sandboxed child processes can ever read or tamper with it.
    let (profile_path, _profile_guard) =
        write_host_only_seatbelt_profile(&req.seatbelt.berth_state_dir, &profile)?;

    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f")
        .arg(&profile_path)
        .arg("--")
        .arg(req.program)
        .args(req.args)
        .current_dir(req.cwd);

    for key in req.env_remove {
        cmd.env_remove(key);
    }
    for (key, val) in req.env_set {
        cmd.env(key, val);
    }
    // Dedicated process group (100% safe Rust via `CommandExt::process_group`):
    // guarantees `berth __daemon` and our teardown can reap the entire descendant tree.
    cmd.process_group(0);

    let status = if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        macos_pty::run_macos_seatbelt_with_pty(cmd, req.projection, req.on_child_pgid)
            .map_err(|e| BerthError::Io(format!("macOS seatbelt PTY launch failed: {e}")))?
    } else {
        macos_pty::run_macos_seatbelt_headless(cmd, req.on_child_pgid)
            .map_err(|e| BerthError::Io(format!("macOS seatbelt launch failed: {e}")))?
    };

    Ok(status)
}

#[cfg(all(unix, any(target_os = "macos", test)))]
#[derive(Debug)]
struct TempFileGuard(PathBuf);

#[cfg(all(unix, any(target_os = "macos", test)))]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Creates a host-only `0600` ephemeral `.sb` policy file under `<berth_state_dir>/sb-profiles/`
/// (`0700`, created via `O_CREAT | O_EXCL | O_NOFOLLOW`) and arms its RAII unlink guard
/// IMMEDIATELY after creation BEFORE writing profile contents.
#[cfg(all(unix, any(target_os = "macos", test)))]
fn write_host_only_seatbelt_profile(
    berth_state_dir: &Path,
    profile: &str,
) -> Result<(PathBuf, TempFileGuard), BerthError> {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

    if berth_state_dir.as_os_str().is_empty() {
        return Err(BerthError::InvalidArgument(
            "seatbelt berth_state_dir must not be empty".into(),
        ));
    }

    let profiles_dir = berth_state_dir.join(SEATBELT_PROFILES_SUBDIR);
    if let Ok(meta) = fs::symlink_metadata(&profiles_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BerthError::Io(format!(
                "refusing symlinked or non-directory seatbelt profiles dir {}",
                profiles_dir.display()
            )));
        }
    } else {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&profiles_dir)
            .map_err(|e| {
                BerthError::Io(format!(
                    "create seatbelt profiles dir {}: {e}",
                    profiles_dir.display()
                ))
            })?;
    }
    fs::set_permissions(&profiles_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        BerthError::Io(format!(
            "chmod 0700 on seatbelt profiles dir {}: {e}",
            profiles_dir.display()
        ))
    })?;

    let profile_path = profiles_dir.join(format!(
        "seatbelt-{}-{}.sb",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&profile_path)
        .map_err(|e| {
            BerthError::Io(format!(
                "create seatbelt profile file {}: {e}",
                profile_path.display()
            ))
        })?;
    // Arm the RAII unlink guard IMMEDIATELY after file creation BEFORE writing content!
    let guard = TempFileGuard(profile_path.clone());

    f.write_all(profile.as_bytes()).map_err(|e| {
        BerthError::Io(format!(
            "write seatbelt profile file {}: {e}",
            profile_path.display()
        ))
    })?;
    f.flush().map_err(|e| {
        BerthError::Io(format!(
            "flush seatbelt profile file {}: {e}",
            profile_path.display()
        ))
    })?;
    drop(f);

    Ok((profile_path, guard))
}

#[cfg(target_os = "macos")]
mod macos_pty {
    use std::collections::VecDeque;
    use std::fs::OpenOptions;
    use std::io::{self, IsTerminal as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::PathBuf;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use crate::projection::ProjectionTable;
    use crate::sandbox::{
        CTRL_RBRACKET_BYTE, PASTE_END_SEQ, PASTE_START_SEQ, PtyInputAction, PtyPasteStateMachine,
    };

    struct RawTermiosGuard {
        saved: rustix::termios::Termios,
    }

    impl RawTermiosGuard {
        fn enter_raw() -> io::Result<Self> {
            let stdin = io::stdin();
            let saved = rustix::termios::tcgetattr(&stdin)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            let mut raw = saved.clone();
            raw.make_raw();
            rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            Ok(Self { saved })
        }
    }

    impl Drop for RawTermiosGuard {
        fn drop(&mut self) {
            let stdin = io::stdin();
            let _ = rustix::termios::tcsetattr(
                &stdin,
                rustix::termios::OptionalActions::Now,
                &self.saved,
            );
        }
    }

    struct SigIdGuard(signal_hook::SigId);

    impl Drop for SigIdGuard {
        fn drop(&mut self) {
            signal_hook::low_level::unregister(self.0);
        }
    }

    fn allocate_macos_pty() -> io::Result<(rustix::fd::OwnedFd, rustix::fd::OwnedFd)> {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

        // Note: on macOS, `OpenptFlags::CLOEXEC` is not defined by POSIX/rustix; set
        // `FD_CLOEXEC` immediately via `fcntl_setfd` after opening the master PTY.
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        grantpt(&master).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        unlockpt(&master).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let name = ptsname(&master, Vec::new())
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let path = PathBuf::from(name.to_string_lossy().into_owned());
        let slave_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)?;
        Ok((master, rustix::fd::OwnedFd::from(slave_file)))
    }

    /// Safely kills any remaining processes in `pgid` (guarding `pgid > 1 && pgid != self_pgid`).
    fn terminate_stray_process_group(pgid: i32) {
        let self_pgid = rustix::process::getpgrp().as_raw_pid();
        if pgid <= 1 || pgid == self_pgid {
            return;
        }
        let Some(pid) = rustix::process::Pid::from_raw(pgid) else {
            return;
        };
        if rustix::process::test_kill_process_group(pid).is_err() {
            return;
        }
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            if rustix::process::test_kill_process_group(pid).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }

    /// Sends `SIGTERM` to `child_pgid`, waits up to `grace` reaping `child`, then escalates to
    /// `SIGKILL` on the entire process group and waits for `child`.
    fn terminate_child_and_group(
        child: &mut Child,
        child_pgid: i32,
        grace: Duration,
    ) -> io::Result<ExitStatus> {
        let self_pgid = rustix::process::getpgrp().as_raw_pid();
        if child_pgid > 1 && child_pgid != self_pgid {
            if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            }
        }
        let deadline = Instant::now() + grace;
        loop {
            if let Some(st) = child.try_wait()? {
                terminate_stray_process_group(child_pgid);
                return Ok(st);
            }
            if Instant::now() >= deadline {
                if child_pgid > 1 && child_pgid != self_pgid {
                    if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                        let _ =
                            rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                    }
                }
                let _ = child.kill();
                return child.wait();
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn run_macos_seatbelt_headless(
        mut cmd: Command,
        on_child_pgid: Option<Box<dyn FnOnce(i32) + Send + '_>>,
    ) -> io::Result<ExitStatus> {
        let term_flag = Arc::new(AtomicBool::new(false));
        let _sigterm_guard = signal_hook::flag::register(
            signal_hook::consts::SIGTERM,
            Arc::clone(&term_flag),
        )
        .ok()
        .map(SigIdGuard);
        let _sighup_guard = signal_hook::flag::register(
            signal_hook::consts::SIGHUP,
            Arc::clone(&term_flag),
        )
        .ok()
        .map(SigIdGuard);

        let mut child = cmd.spawn()?;
        let child_pgid = child.id() as i32;
        if let Some(cb) = on_child_pgid {
            cb(child_pgid);
        }

        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if term_flag.load(Ordering::Acquire) {
                break terminate_child_and_group(&mut child, child_pgid, Duration::from_secs(1))?;
            }
            std::thread::sleep(Duration::from_millis(25));
        };

        terminate_stray_process_group(child_pgid);
        Ok(status)
    }

    pub fn run_macos_seatbelt_with_pty(
        mut cmd: Command,
        projection: &ProjectionTable,
        on_child_pgid: Option<Box<dyn FnOnce(i32) + Send + '_>>,
    ) -> io::Result<ExitStatus> {
        let (master_fd, slave_fd) = allocate_macos_pty()?;
        let host_stdin = io::stdin();
        let mut host_stdout = io::stdout();

        if let Ok(ws) = rustix::termios::tcgetwinsize(&host_stdin) {
            let _ = rustix::termios::tcsetwinsize(&master_fd, ws);
        }

        let slave_in = rustix::io::fcntl_dupfd_cloexec(&slave_fd, 0)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let slave_out = rustix::io::fcntl_dupfd_cloexec(&slave_fd, 0)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        cmd.stdin(Stdio::from(slave_in));
        cmd.stdout(Stdio::from(slave_out));
        if io::stderr().is_terminal() {
            let slave_err = rustix::io::fcntl_dupfd_cloexec(&slave_fd, 0)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            cmd.stderr(Stdio::from(slave_err));
        }

        let _raw_guard = RawTermiosGuard::enter_raw()?;
        let winch_flag = Arc::new(AtomicBool::new(false));
        let _winch_guard = signal_hook::flag::register(
            signal_hook::consts::SIGWINCH,
            Arc::clone(&winch_flag),
        )
        .ok()
        .map(SigIdGuard);
        let term_flag = Arc::new(AtomicBool::new(false));
        let _sigterm_guard = signal_hook::flag::register(
            signal_hook::consts::SIGTERM,
            Arc::clone(&term_flag),
        )
        .ok()
        .map(SigIdGuard);
        let _sighup_guard = signal_hook::flag::register(
            signal_hook::consts::SIGHUP,
            Arc::clone(&term_flag),
        )
        .ok()
        .map(SigIdGuard);

        let mut child = cmd.spawn()?;
        // Drop `cmd` and `slave_fd` immediately so zero parent-held slave FDs remain.
        drop(cmd);
        drop(slave_fd);

        let child_pgid = child.id() as i32;
        if let Some(cb) = on_child_pgid {
            cb(child_pgid);
        }

        // Put ONLY our freshly opened PTY master into O_NONBLOCK (never mutate host stdin/stdout).
        let cur_flags = rustix::fs::fcntl_getfl(&master_fd)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        rustix::fs::fcntl_setfl(&master_fd, cur_flags | rustix::fs::OFlags::NONBLOCK)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;

        let mut parser = PtyPasteStateMachine::new();
        let mut to_master: VecDeque<u8> = VecDeque::new();
        let mut stdin_eof = false;
        let mut master_closed = false;
        let mut lone_esc_since: Option<Instant> = None;
        let mut exit_status: Option<ExitStatus> = None;
        let mut out_buf = [0u8; 16 * 1024];
        let mut in_buf = [0u8; 4096];

        loop {
            if winch_flag.swap(false, Ordering::AcqRel) {
                if let Ok(ws) = rustix::termios::tcgetwinsize(&host_stdin) {
                    let _ = rustix::termios::tcsetwinsize(&master_fd, ws);
                }
            }

            if parser.has_lone_esc() {
                let start = *lone_esc_since.get_or_insert_with(Instant::now);
                if start.elapsed() >= Duration::from_millis(50) {
                    if let Some(esc) = parser.flush_lone_esc() {
                        to_master.extend(esc);
                    }
                    lone_esc_since = None;
                }
            } else {
                lone_esc_since = None;
            }

            if exit_status.is_none() && term_flag.load(Ordering::Acquire) {
                exit_status = Some(terminate_child_and_group(
                    &mut child,
                    child_pgid,
                    Duration::from_secs(1),
                )?);
            }

            if exit_status.is_none() {
                if let Some(st) = child.try_wait()? {
                    exit_status = Some(st);
                }
            }

            if exit_status.is_some() {
                // Drain trailing PTY output briefly before restoring host terminal state.
                let drain_deadline = Instant::now() + Duration::from_millis(120);
                while !master_closed && Instant::now() < drain_deadline {
                    match rustix::io::read(&master_fd, &mut out_buf) {
                        Ok(0) | Err(rustix::io::Errno::IO) => break,
                        Ok(n) => {
                            let _ = host_stdout.write_all(&out_buf[..n]);
                            let _ = host_stdout.flush();
                        }
                        Err(rustix::io::Errno::AGAIN) => {
                            let ts = rustix::event::Timespec {
                                tv_sec: 0,
                                tv_nsec: 15_000_000,
                            };
                            let mut pfd = [rustix::event::PollFd::new(
                                &master_fd,
                                rustix::event::PollFlags::IN,
                            )];
                            match rustix::event::poll(&mut pfd, Some(&ts)) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(rustix::io::Errno::INTR) => continue,
                                Err(_) => break,
                            }
                        }
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => break,
                    }
                }
                break;
            }

            let mut pollfds = Vec::with_capacity(2);
            let stdin_idx = if !stdin_eof {
                pollfds.push(rustix::event::PollFd::new(
                    &host_stdin,
                    rustix::event::PollFlags::IN,
                ));
                Some(0usize)
            } else {
                None
            };
            let master_idx = if !master_closed {
                let mut mflags = rustix::event::PollFlags::IN;
                if !to_master.is_empty() {
                    mflags |= rustix::event::PollFlags::OUT;
                }
                let idx = pollfds.len();
                pollfds.push(rustix::event::PollFd::new(&master_fd, mflags));
                Some(idx)
            } else {
                None
            };

            let timeout_ms: i64 = if parser.has_lone_esc() { 20 } else { 50 };
            let ts = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: timeout_ms * 1_000_000,
            };
            match rustix::event::poll(&mut pollfds, Some(&ts)) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(io::Error::from_raw_os_error(e.raw_os_error())),
            }

            if let Some(mi) = master_idx {
                let revents = pollfds[mi].revents();
                if revents.intersects(
                    rustix::event::PollFlags::IN
                        | rustix::event::PollFlags::HUP
                        | rustix::event::PollFlags::ERR,
                ) {
                    loop {
                        match rustix::io::read(&master_fd, &mut out_buf) {
                            Ok(0) | Err(rustix::io::Errno::IO) => {
                                master_closed = true;
                                break;
                            }
                            Ok(n) => {
                                let _ = host_stdout.write_all(&out_buf[..n]);
                                let _ = host_stdout.flush();
                            }
                            Err(rustix::io::Errno::AGAIN) => break,
                            Err(rustix::io::Errno::INTR) => continue,
                            Err(_) => {
                                master_closed = true;
                                break;
                            }
                        }
                    }
                }
                if !master_closed && revents.contains(rustix::event::PollFlags::OUT) {
                    drain_to_master(&master_fd, &mut to_master);
                }
            }

            if let Some(si) = stdin_idx {
                let revents = pollfds[si].revents();
                if revents.intersects(
                    rustix::event::PollFlags::IN
                        | rustix::event::PollFlags::HUP
                        | rustix::event::PollFlags::ERR,
                ) {
                    match rustix::io::read(&host_stdin, &mut in_buf) {
                        Ok(0) => {
                            stdin_eof = true;
                            for action in parser.finish_on_eof() {
                                handle_pty_action(action, projection, &mut to_master);
                            }
                        }
                        Ok(n) => {
                            feed_input_chunk(&mut parser, &in_buf[..n], projection, &mut to_master);
                        }
                        Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
                        Err(_) => {
                            stdin_eof = true;
                        }
                    }
                }
            }

            if !master_closed && !to_master.is_empty() {
                drain_to_master(&master_fd, &mut to_master);
            }
        }

        terminate_stray_process_group(child_pgid);
        match exit_status {
            Some(st) => Ok(st),
            None => child.wait(),
        }
    }

    fn feed_input_chunk(
        parser: &mut PtyPasteStateMachine,
        chunk: &[u8],
        projection: &ProjectionTable,
        to_master: &mut VecDeque<u8>,
    ) {
        let mut pending = chunk.to_vec();
        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            for action in parser.feed(&batch) {
                match action {
                    PtyInputAction::CtrlRBracket { remaining } => {
                        to_master.push_back(CTRL_RBRACKET_BYTE);
                        pending = remaining;
                        break;
                    }
                    other => handle_pty_action(other, projection, to_master),
                }
            }
        }
    }

    fn handle_pty_action(
        action: PtyInputAction,
        projection: &ProjectionTable,
        to_master: &mut VecDeque<u8>,
    ) {
        match action {
            PtyInputAction::Forward(bytes) => to_master.extend(bytes),
            PtyInputAction::CompletedPaste(paste_bytes) => {
                match projection.rewrite_pasted_bytes(&paste_bytes) {
                    Ok(rewritten) => {
                        to_master.extend(PASTE_START_SEQ);
                        to_master.extend(rewritten);
                        to_master.extend(PASTE_END_SEQ);
                    }
                    Err(()) => {
                        let mut err = io::stderr();
                        let _ = write!(err, "\x07\r\n[berth] blocked paste: invalid UTF-8\r\n");
                        let _ = err.flush();
                    }
                }
            }
            PtyInputAction::CtrlRBracket { .. } => {
                to_master.push_back(CTRL_RBRACKET_BYTE);
            }
        }
    }

    fn drain_to_master(master_fd: &rustix::fd::OwnedFd, to_master: &mut VecDeque<u8>) {
        while !to_master.is_empty() {
            let slice = to_master.as_slices().0;
            if slice.is_empty() {
                to_master.make_contiguous();
                continue;
            }
            match rustix::io::write(master_fd, slice) {
                Ok(0) => break,
                Ok(n) => {
                    to_master.drain(..n);
                }
                Err(rustix::io::Errno::AGAIN) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => {
                    to_master.clear();
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> MacOsSeatbeltSpec {
        MacOsSeatbeltSpec {
            real_home: PathBuf::from("/Users/alice"),
            virtual_home: PathBuf::from("/Users/Shared/dev"),
            account_cage_dir: PathBuf::from("/Users/Shared/.berth/c/acct-0123456789abcdef"),
            berth_config_dir: PathBuf::from("/Users/alice/.config/berth"),
            berth_state_dir: PathBuf::from("/Users/alice/.local/state/berth"),
            shim_port: 41001,
            proxy_port: 41002,
            nfs_port: 41003,
            allow_localhost: false,
            deny_security_server: true,
        }
    }

    #[test]
    fn strict_profile_uses_localhost_only_and_never_emits_127_0_0_1() {
        let spec = sample_spec();
        let sbpl = build_seatbelt_profile(&spec).expect("build strict profile");

        assert!(sbpl.starts_with("(version 1)\n(allow default)\n"));
        assert!(
            !sbpl.contains("127.0.0.1"),
            "Seatbelt SBPL must NEVER contain 127.0.0.1"
        );
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:41001\"))"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:41002\"))"));
        assert!(sbpl.contains("(deny network-outbound (remote tcp \"localhost:41003\"))"));
        assert!(!sbpl.contains("localhost:*"));

        let deny_net_idx = sbpl.find("(deny network*)").unwrap();
        let allow_shim_idx = sbpl
            .find("(allow network-outbound (remote tcp \"localhost:41001\"))")
            .unwrap();
        assert!(
            deny_net_idx < allow_shim_idx,
            "(deny network*) must precede port allowlist"
        );

        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice\"))"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/private/Users/alice\"))"));
        assert!(
            sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.config/berth\"))")
        );
        assert!(sbpl.contains(
            "(deny file-read* file-write* (subpath \"/Users/alice/.local/state/berth\"))"
        ));

        let deny_berth_idx = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/Shared/.berth\"))")
            .expect("deny shared berth root");
        let allow_cage_idx = sbpl
            .find("(allow file-read* file-write* (subpath \"/Users/Shared/.berth/c/acct-0123456789abcdef\"))")
            .expect("allow account cage dir");
        assert!(
            deny_berth_idx < allow_cage_idx,
            "account cage allow must come AFTER /Users/Shared/.berth deny"
        );

        assert!(sbpl.contains("(deny system-privilege)"));
        assert!(sbpl.contains("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))"));
    }

    #[test]
    fn allow_localhost_permits_loopback_wildcard_but_still_denies_nfs_port_last() {
        let mut spec = sample_spec();
        spec.allow_localhost = true;
        spec.deny_security_server = false;

        let sbpl = build_seatbelt_profile(&spec).expect("build allow_localhost profile");
        assert!(!sbpl.contains("127.0.0.1"));

        let deny_net = sbpl.find("(deny network*)").unwrap();
        let bind_lo = sbpl
            .find("(allow network-bind (local tcp \"localhost:*\"))")
            .unwrap();
        let in_lo = sbpl
            .find("(allow network-inbound (local tcp \"localhost:*\"))")
            .unwrap();
        let out_lo = sbpl
            .find("(allow network-outbound (remote tcp \"localhost:*\"))")
            .unwrap();
        let deny_nfs = sbpl
            .find("(deny network-outbound (remote tcp \"localhost:41003\"))")
            .unwrap();

        assert!(deny_net < bind_lo);
        assert!(bind_lo < in_lo);
        assert!(in_lo < out_lo);
        assert!(
            out_lo < deny_nfs,
            "NFS port deny MUST come AFTER localhost:* allow so last-match-wins blocks NFS"
        );
        assert!(!sbpl.contains("com.apple.SecurityServer"));
    }

    #[test]
    fn escapes_backslashes_and_quotes_in_paths() {
        let mut spec = sample_spec();
        spec.real_home = PathBuf::from(r#"/Users/al"ice\home/"#);
        spec.account_cage_dir = PathBuf::from(r#"/Users/Shared/.berth/c/dir"with\slash/"#);

        let sbpl = build_seatbelt_profile(&spec).expect("escaped profile");
        assert!(sbpl.contains(
            r#"(deny file-read* file-write* (subpath "/Users/al\"ice\\home"))"#
        ));
        assert!(sbpl.contains(
            r#"(deny file-read* file-write* (subpath "/private/Users/al\"ice\\home"))"#
        ));
        assert!(sbpl.contains(
            r#"(allow file-read* file-write* (subpath "/Users/Shared/.berth/c/dir\"with\\slash"))"#
        ));
    }

    #[test]
    fn rejects_nul_and_control_characters_in_paths() {
        for bad in [
            "/Users/alice\0evil",
            "/Users/alice\n(allow network*)",
            "/Users/alice\revil",
            "/Users/alice\tevil",
            "/Users/alice\x7fevil",
            "",
        ] {
            let mut spec = sample_spec();
            spec.real_home = PathBuf::from(bad);
            assert!(
                build_seatbelt_profile(&spec).is_err(),
                "expected rejection for path {:?}",
                bad
            );

            let mut spec2 = sample_spec();
            spec2.account_cage_dir = PathBuf::from(bad);
            assert!(
                build_seatbelt_profile(&spec2).is_err(),
                "expected rejection for account_cage_dir {:?}",
                bad
            );

            let mut spec3 = sample_spec();
            spec3.berth_config_dir = PathBuf::from(bad);
            assert!(
                build_seatbelt_profile(&spec3).is_err(),
                "expected rejection for berth_config_dir {:?}",
                bad
            );

            let mut spec4 = sample_spec();
            spec4.berth_state_dir = PathBuf::from(bad);
            assert!(
                build_seatbelt_profile(&spec4).is_err(),
                "expected rejection for berth_state_dir {:?}",
                bad
            );

            let mut spec5 = sample_spec();
            spec5.virtual_home = PathBuf::from(bad);
            assert!(
                build_seatbelt_profile(&spec5).is_err(),
                "expected rejection for virtual_home {:?}",
                bad
            );
        }
    }

    #[test]
    fn rejects_nfs_port_collision_with_shim_or_proxy() {
        let mut spec = sample_spec();
        spec.nfs_port = spec.shim_port;
        assert!(build_seatbelt_profile(&spec).is_err());

        let mut spec2 = sample_spec();
        spec2.nfs_port = spec2.proxy_port;
        assert!(build_seatbelt_profile(&spec2).is_err());
    }

    #[test]
    fn non_users_real_home_omits_private_users_companion() {
        let mut spec = sample_spec();
        spec.real_home = PathBuf::from("/opt/custom/home");
        spec.berth_config_dir = PathBuf::from("/opt/berth/config");
        spec.berth_state_dir = PathBuf::from("/opt/berth/state");

        let sbpl = build_seatbelt_profile(&spec).expect("non-Users home profile");
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/opt/custom/home\"))"));
        assert!(!sbpl.contains("/private/opt/custom/home"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_launcher_fails_closed() {
        let spec = sample_spec();
        let proj = ProjectionTable::for_macos(PathBuf::from("/Users/alice"));
        let err = launch_in_macos_seatbelt(MacOsLaunchRequest {
            seatbelt: &spec,
            program: Path::new("/bin/echo"),
            args: &[],
            cwd: Path::new("/tmp"),
            env_set: &[],
            env_remove: &[],
            projection: &proj,
            on_child_pgid: None,
        })
        .expect_err("must fail closed on non-macOS");
        assert!(matches!(err, BerthError::StrictIsolationUnavailable(_)));
    }

    #[cfg(unix)]
    #[test]
    fn host_only_seatbelt_profile_uses_state_dir_0700_and_0600_and_unlinks_on_drop() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("berth-state");
        let sbpl = "(version 1)\n(allow default)\n";

        let (profile_path, guard) =
            write_host_only_seatbelt_profile(&state_dir, sbpl).expect("write profile");

        let profiles_dir = state_dir.join(SEATBELT_PROFILES_SUBDIR);
        assert_eq!(profile_path.parent(), Some(profiles_dir.as_path()));
        assert_eq!(
            std::fs::metadata(&profiles_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&profile_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&profile_path).unwrap(), sbpl);

        drop(guard);
        assert!(
            !profile_path.exists(),
            "TempFileGuard must unlink ephemeral .sb profile on drop"
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_only_seatbelt_profile_rejects_symlinked_profiles_dir() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("state");
        let target_dir = tmp.path().join("escape");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        symlink(&target_dir, state_dir.join(SEATBELT_PROFILES_SUBDIR)).unwrap();

        let err = write_host_only_seatbelt_profile(&state_dir, "(version 1)\n(allow default)\n")
            .expect_err("symlinked sb-profiles directory must be rejected");
        assert!(
            err.to_string().contains("symlinked"),
            "unexpected error: {err}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sandbox_exec_reads_host_only_profile_while_child_cannot_read_profiles_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("state");
        let cfg_dir = tmp.path().join("config");
        let cage_dir = tmp.path().join("cage");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&cage_dir).unwrap();

        let spec = MacOsSeatbeltSpec {
            real_home: tmp.path().join("fake-home"),
            virtual_home: PathBuf::from("/Users/Shared/dev"),
            account_cage_dir: cage_dir.clone(),
            berth_config_dir: cfg_dir,
            berth_state_dir: state_dir.clone(),
            shim_port: 41001,
            proxy_port: 41002,
            nfs_port: 41003,
            allow_localhost: false,
            deny_security_server: true,
        };
        let sbpl = build_seatbelt_profile(&spec).expect("build profile");
        let (profile_path, _guard) =
            write_host_only_seatbelt_profile(&state_dir, &sbpl).expect("write profile");

        // `sandbox-exec` itself reads `profile_path` BEFORE entering the sandbox, so running
        // `/usr/bin/true` succeeds cleanly, while the sandboxed child trying to read
        // `profile_path` inside denied `berth_state_dir/sb-profiles` fails with EPERM.
        let ok_status = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-f")
            .arg(&profile_path)
            .arg("--")
            .arg("/usr/bin/true")
            .status()
            .expect("run sandbox-exec true");
        assert!(
            ok_status.success(),
            "sandbox-exec must read host-only .sb profile cleanly before entering sandbox"
        );

        let deny_status = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-f")
            .arg(&profile_path)
            .arg("--")
            .arg("/bin/cat")
            .arg(&profile_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run sandbox-exec cat profile");
        assert!(
            !deny_status.success(),
            "sandboxed child must NEVER be able to read host-only .sb profile"
        );
    }
}
