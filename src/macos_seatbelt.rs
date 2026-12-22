//! macOS Seatbelt (`sandbox-exec`) SBPL policy generator and direct safe-Rust launcher.
//!
//! Security & empirically verified macOS Seatbelt semantics:
//! 1. **Loopback-only TCP allowlist**: Seatbelt `(remote ip ...)` / `(remote tcp ...)` only
//!    accepts `"localhost"` or `"*"` — NEVER emit `"127.0.0.1:PORT"`.
//!    - Strict mode (`allow_localhost == false`): `(deny network*)` followed by explicit
//!      `(allow network-outbound (remote tcp "localhost:<port>"))` for ONLY the session's
//!      `shim_port`, `proxy_port`, and (when non-zero) `tool_port`. All other loopback ports
//!      and ALL external IPs fail with `EPERM (errno=1)`.
//!    - Localhost dev mode (`allow_localhost == true`): permits `localhost:*` TCP bind/inbound/
//!      outbound while still blocking all external IPs.
//! 2. **Targeted host secret & AI-state isolation (zero FUSE / zero NFSv3)**: Denies
//!    `file-read*` and `file-write*` on Berth config/state directories (custom, default, and
//!    legacy `ags`), `/Users/Shared/.berth`, and host AI state paths (`<real_home>/.claude`,
//!    `.claude.json`, `.codex`, `.gemini`, `.grok`, including `/private/...` and
//!    `/System/Volumes/Data/...` aliases), allows `file-read-metadata` on ancestor directories
//!    of `account_cage_dir` so traversal through denied parents succeeds, and re-allows ONLY
//!    this session's `account_cage_dir`.
//! 3. **Direct TTY / process-group lifecycle containment**: Spawns `/usr/bin/sandbox-exec`
//!    directly inheriting stdin/stdout/stderr in a dedicated process group
//!    (`CommandExt::process_group(0)` — 100% safe Rust under `#![forbid(unsafe_code)]`), hands
//!    over the controlling terminal foreground process group via `ForegroundPgrpGuard`, and
//!    reports `child_pgid` immediately via `on_child_pgid` so `berth __daemon` guarantees zero
//!    orphaned descendants after `bh` exits.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use crate::berth::BerthError;

/// Shared Berth cage root directory on macOS (`/Users/Shared/.berth`).
const MACOS_SHARED_BERTH_ROOT: &str = "/Users/Shared/.berth";

/// Host AI state entries under `<real_home>` that are always denied to sandboxed sessions.
const HOST_AI_STATE_ENTRIES: &[&str] = &[
    ".claude",
    ".claude.json",
    ".codex",
    ".gemini",
    ".grok",
];

/// Default and legacy Berth/AGS config & state relative directories under `<real_home>`.
const DEFAULT_BERTH_REL_DIRS: &[&str] = &[
    ".config/berth",
    ".local/state/berth",
    ".config/ags",
    ".local/state/ags",
];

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
    pub account_cage_dir: PathBuf,
    pub berth_config_dir: PathBuf,
    pub berth_state_dir: PathBuf,
    pub shim_port: u16,
    pub proxy_port: u16,
    pub tool_port: u16,
    pub allow_localhost: bool,
    pub deny_security_server: bool,
    /// Validated non-credential host workflow asset paths (skills/agents/hooks/rules/instruction
    /// files) re-allowed strictly read-only (`file-read*`, NEVER `file-write*`).
    pub ro_shared_paths: Vec<PathBuf>,
}

/// Request to execute a command directly under macOS Seatbelt (`/usr/bin/sandbox-exec`).
pub struct MacOsLaunchRequest<'a> {
    pub seatbelt: &'a MacOsSeatbeltSpec,
    pub program: &'a Path,
    pub args: &'a [String],
    pub cwd: &'a Path,
    pub env_set: &'a [(String, String)],
    pub env_remove: &'a [String],
    pub shim: Option<&'a crate::cage_shim::CageShimHandle>,
    pub auto_rebind: bool,
    pub on_child_pgid: Option<Box<dyn FnOnce(i32) + Send + 'a>>,
}

/// Validates and normalizes a filesystem path for embedding inside an SBPL `"..."` string literal.
///
/// Rejects empty paths, non-UTF-8 paths, NUL bytes, and any ASCII/Unicode control characters.
/// Strips redundant trailing slashes (except `"/"`).
fn normalize_sbpl_path(path: &Path, label: &str) -> Result<String, BerthError> {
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
    Ok(normalized.to_string())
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

fn join_normalized_path(base: &str, rel: &str) -> String {
    if base == "/" {
        format!("/{rel}")
    } else {
        format!("{base}/{rel}")
    }
}

/// Expands a normalized macOS path into its canonical path plus `/private/...` and
/// `/System/Volumes/Data/...` firmlink/symlink aliases (when applicable).
fn macos_path_aliases(norm: &str) -> Vec<String> {
    let mut aliases = Vec::with_capacity(3);
    aliases.push(norm.to_string());
    if let Some(rest) = norm.strip_prefix("/private/Users/") {
        let canonical = format!("/Users/{rest}");
        aliases.push(canonical.clone());
        aliases.push(format!("/System/Volumes/Data{canonical}"));
    } else if let Some(rest) = norm.strip_prefix("/System/Volumes/Data/Users/") {
        let canonical = format!("/Users/{rest}");
        aliases.push(canonical.clone());
        aliases.push(format!("/private{canonical}"));
    } else if norm.starts_with("/Users/") || norm == "/Users" {
        aliases.push(format!("/private{norm}"));
        aliases.push(format!("/System/Volumes/Data{norm}"));
    } else if let Some(rest) = norm.strip_prefix("/private/var/") {
        aliases.push(format!("/var/{rest}"));
    } else if let Some(rest) = norm.strip_prefix("/private/tmp/") {
        aliases.push(format!("/tmp/{rest}"));
    } else if norm.starts_with("/var/") || norm.starts_with("/tmp/") {
        aliases.push(format!("/private{norm}"));
    }
    aliases
}

/// Collects strict ancestor directories of `path` (excluding `"/"`), ordered shallowest-to-deepest.
fn ancestor_dirs_top_down(path: &str) -> Vec<String> {
    let mut parents = Vec::new();
    let mut cur = Path::new(path);
    while let Some(parent) = cur.parent() {
        let Some(p_str) = parent.to_str() else {
            break;
        };
        if p_str.is_empty() || p_str == "/" {
            break;
        }
        parents.push(p_str.to_string());
        cur = parent;
    }
    parents.reverse();
    parents
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn push_deny_subpath(out: &mut String, path: &str) {
    let escaped = escape_sbpl_string(path);
    let _ = writeln!(out, "(deny file-read* file-write* (subpath \"{escaped}\"))");
}

fn push_allow_metadata_literal(out: &mut String, path: &str) {
    let escaped = escape_sbpl_string(path);
    let _ = writeln!(out, "(allow file-read-metadata (literal \"{escaped}\"))");
}

fn push_allow_subpath(out: &mut String, path: &str) {
    let escaped = escape_sbpl_string(path);
    let _ = writeln!(out, "(allow file-read* file-write* (subpath \"{escaped}\"))");
}

fn push_allow_read_only_subpath(out: &mut String, path: &str) {
    let escaped = escape_sbpl_string(path);
    let _ = writeln!(out, "(allow file-read* (subpath \"{escaped}\"))");
}

/// Builds a verified macOS Seatbelt SBPL `(version 1)` profile from `spec`.
///
/// Rule ordering relies on SBPL last-match-wins evaluation:
/// - `(allow default)` establishes baseline macOS runtime permissions.
/// - `(deny network*)` blocks all sockets, then allows ONLY the scoped loopback TCP rules
///   (`shim_port`, `proxy_port`, and non-zero `tool_port`, or `localhost:*` when
///   `allow_localhost` is enabled).
/// - Berth config/state directories (custom, default, legacy `ags`), `/Users/Shared/.berth`,
///   and host AI state paths (`<real_home>/.claude`, `.claude.json`, `.codex`, `.gemini`,
///   `.grok`) are denied across their macOS path aliases.
/// - `file-read-metadata` is allowed on ancestor directories of `account_cage_dir` (and its
///   aliases) so traversal through denied parents works, then ONLY `account_cage_dir` (and its
///   aliases) is re-allowed for `file-read* file-write*`.
/// - `(deny system-privilege)` and optional `com.apple.SecurityServer` Mach lookup deny are applied.
pub fn build_seatbelt_profile(spec: &MacOsSeatbeltSpec) -> Result<String, BerthError> {
    let real_home_norm = normalize_sbpl_path(&spec.real_home, "real_home")?;
    let cage_norm = normalize_sbpl_path(&spec.account_cage_dir, "account_cage_dir")?;
    let config_norm = normalize_sbpl_path(&spec.berth_config_dir, "berth_config_dir")?;
    let state_norm = normalize_sbpl_path(&spec.berth_state_dir, "berth_state_dir")?;

    let mut sbpl = String::with_capacity(2048);
    sbpl.push_str("(version 1)\n");
    sbpl.push_str("(allow default)\n\n");

    // 1. Network isolation (NEVER emit "127.0.0.1" — macOS Seatbelt requires "localhost").
    sbpl.push_str(";; Network isolation\n");
    sbpl.push_str("(deny network*)\n");
    if spec.allow_localhost {
        sbpl.push_str("(allow network-bind (local tcp \"localhost:*\"))\n");
        sbpl.push_str("(allow network-inbound (local tcp \"localhost:*\"))\n");
        sbpl.push_str("(allow network-outbound (remote tcp \"localhost:*\"))\n");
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
        if spec.tool_port != 0
            && spec.tool_port != spec.shim_port
            && spec.tool_port != spec.proxy_port
        {
            let _ = writeln!(
                sbpl,
                "(allow network-outbound (remote tcp \"localhost:{}\"))",
                spec.tool_port
            );
        }
    }

    // 2. Host filesystem isolation (last-match-wins).
    sbpl.push_str("\n;; Host filesystem isolation\n");
    let mut deny_paths: Vec<String> = Vec::new();

    // Berth config & state directories (explicit + default/legacy under real_home + shared root).
    for alias in macos_path_aliases(&config_norm) {
        push_unique(&mut deny_paths, alias);
    }
    for alias in macos_path_aliases(&state_norm) {
        push_unique(&mut deny_paths, alias);
    }
    for rel in DEFAULT_BERTH_REL_DIRS {
        let full = join_normalized_path(&real_home_norm, rel);
        for alias in macos_path_aliases(&full) {
            push_unique(&mut deny_paths, alias);
        }
    }
    for alias in macos_path_aliases(MACOS_SHARED_BERTH_ROOT) {
        push_unique(&mut deny_paths, alias);
    }

    // Host real AI state paths (isolated so agents only see their per-account cage).
    for entry in HOST_AI_STATE_ENTRIES {
        let full = join_normalized_path(&real_home_norm, entry);
        for alias in macos_path_aliases(&full) {
            push_unique(&mut deny_paths, alias);
        }
    }

    for denied in &deny_paths {
        push_deny_subpath(&mut sbpl, denied);
    }

    // Allow ONLY `lstat`/`getattrlist` metadata traversal on ancestor directories of
    // `account_cage_dir` (and its aliases) so `realpath()` / path traversal through denied
    // parent directories succeeds without permitting `readdir` (`file-read-data`) on siblings.
    let cage_aliases = macos_path_aliases(&cage_norm);
    let mut ancestor_literals: Vec<String> = Vec::new();
    for alias in &cage_aliases {
        for ancestor in ancestor_dirs_top_down(alias) {
            push_unique(&mut ancestor_literals, ancestor);
        }
    }
    for ancestor in &ancestor_literals {
        push_allow_metadata_literal(&mut sbpl, ancestor);
    }

    // Re-allow ONLY this session's `account_cage_dir` (and its aliases).
    for alias in &cage_aliases {
        push_allow_subpath(&mut sbpl, alias);
    }

    // Re-allow validated host non-credential workflow assets strictly read-only
    // (`file-read*`, NEVER `file-write*`), with metadata-only ancestor traversal.
    if !spec.ro_shared_paths.is_empty() {
        let mut ro_ancestors: Vec<String> = Vec::new();
        let mut ro_aliases: Vec<String> = Vec::new();
        for ro_path in &spec.ro_shared_paths {
            let ro_norm = normalize_sbpl_path(ro_path, "ro_shared_path")?;
            for alias in macos_path_aliases(&ro_norm) {
                for ancestor in ancestor_dirs_top_down(&alias) {
                    if !ancestor_literals.contains(&ancestor) {
                        push_unique(&mut ro_ancestors, ancestor);
                    }
                }
                push_unique(&mut ro_aliases, alias);
            }
        }
        for ancestor in &ro_ancestors {
            push_allow_metadata_literal(&mut sbpl, ancestor);
        }
        for alias in &ro_aliases {
            push_allow_read_only_subpath(&mut sbpl, alias);
        }
    }

    // 3. Privilege & Keychain isolation.
    sbpl.push_str("\n;; Privilege isolation\n");
    sbpl.push_str("(deny system-privilege)\n");
    if spec.deny_security_server {
        sbpl.push_str("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))\n");
    }

    Ok(sbpl)
}

/// Launches `req.program` directly inside macOS Seatbelt (`/usr/bin/sandbox-exec`) in a
/// dedicated process group, inheriting real stdin/stdout/stderr with foreground TTY handoff.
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
    // Inherits real stdin/stdout/stderr directly (zero PTY proxy).
    cmd.process_group(0);

    let mut child = cmd
        .spawn()
        .map_err(|e| BerthError::Io(format!("macOS seatbelt launch failed: {e}")))?;

    let child_pgid = child.id() as i32;
    // Transfer foreground TTY ownership BEFORE synchronous daemon RPC to prevent SIGTTIN race.
    let _fg = crate::sandbox::ForegroundPgrpGuard::acquire(child_pgid);
    if let Some(cb) = req.on_child_pgid {
        cb(child_pgid);
    }

    let status = if let Some(shim) = req.shim {
        crate::sandbox::wait_child_or_rebind(child, shim, req.auto_rebind)
    } else {
        child.wait()
    }
    .map_err(|e| BerthError::Io(format!("wait for macOS seatbelt child failed: {e}")))?;

    drop(_fg);
    terminate_stray_process_group(child_pgid);

    Ok(status)
}

/// Safely kills any remaining processes in `pgid` (guarding `pgid > 1 && pgid != self_pgid`).
#[cfg(target_os = "macos")]
fn terminate_stray_process_group(pgid: i32) {
    use std::time::{Duration, Instant};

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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> MacOsSeatbeltSpec {
        MacOsSeatbeltSpec {
            real_home: PathBuf::from("/Users/alice"),
            account_cage_dir: PathBuf::from("/Users/alice/.local/state/berth/cages/acct-0123456789abcdef"),
            berth_config_dir: PathBuf::from("/Users/alice/.config/berth"),
            berth_state_dir: PathBuf::from("/Users/alice/.local/state/berth"),
            shim_port: 41001,
            proxy_port: 41002,
            tool_port: 0,
            allow_localhost: false,
            deny_security_server: true,
            ro_shared_paths: Vec::new(),
        }
    }

    #[test]
    fn strict_profile_uses_localhost_only_and_isolates_berth_and_ai_state_paths() {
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
        assert!(!sbpl.contains("localhost:*"));

        let deny_net_idx = sbpl.find("(deny network*)").unwrap();
        let allow_shim_idx = sbpl
            .find("(allow network-outbound (remote tcp \"localhost:41001\"))")
            .unwrap();
        assert!(
            deny_net_idx < allow_shim_idx,
            "(deny network*) must precede port allowlist"
        );

        // Route A must NOT blanket-deny real_home (so real workspace dirs under /Users/alice remain accessible).
        assert!(
            !sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice\"))"),
            "Route A must not blanket-deny real_home"
        );

        // Berth config/state, legacy ags dirs, shared root, and host AI state dirs MUST be denied
        // along with /private and /System/Volumes/Data aliases.
        for expected_denied in [
            "/Users/alice/.config/berth",
            "/private/Users/alice/.config/berth",
            "/System/Volumes/Data/Users/alice/.config/berth",
            "/Users/alice/.local/state/berth",
            "/private/Users/alice/.local/state/berth",
            "/System/Volumes/Data/Users/alice/.local/state/berth",
            "/Users/alice/.config/ags",
            "/private/Users/alice/.config/ags",
            "/System/Volumes/Data/Users/alice/.config/ags",
            "/Users/alice/.local/state/ags",
            "/private/Users/alice/.local/state/ags",
            "/System/Volumes/Data/Users/alice/.local/state/ags",
            "/Users/Shared/.berth",
            "/private/Users/Shared/.berth",
            "/System/Volumes/Data/Users/Shared/.berth",
            "/Users/alice/.claude",
            "/private/Users/alice/.claude",
            "/System/Volumes/Data/Users/alice/.claude",
            "/Users/alice/.claude.json",
            "/private/Users/alice/.claude.json",
            "/System/Volumes/Data/Users/alice/.claude.json",
            "/Users/alice/.codex",
            "/private/Users/alice/.codex",
            "/System/Volumes/Data/Users/alice/.codex",
            "/Users/alice/.gemini",
            "/private/Users/alice/.gemini",
            "/System/Volumes/Data/Users/alice/.gemini",
            "/Users/alice/.grok",
            "/private/Users/alice/.grok",
            "/System/Volumes/Data/Users/alice/.grok",
        ] {
            let rule = format!("(deny file-read* file-write* (subpath \"{expected_denied}\"))");
            assert!(
                sbpl.contains(&rule),
                "missing expected deny rule: {rule}"
            );
        }

        // Ancestor metadata rules must allow traversal through denied parent directories.
        let deny_state_idx = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/alice/.local/state/berth\"))")
            .expect("deny state dir");
        for expected_ancestor in [
            "/Users/alice/.local/state/berth",
            "/Users/alice/.local/state/berth/cages",
            "/private/Users/alice/.local/state/berth",
            "/private/Users/alice/.local/state/berth/cages",
            "/System/Volumes/Data/Users/alice/.local/state/berth",
            "/System/Volumes/Data/Users/alice/.local/state/berth/cages",
        ] {
            let meta_rule = format!("(allow file-read-metadata (literal \"{expected_ancestor}\"))");
            let meta_idx = sbpl
                .find(&meta_rule)
                .unwrap_or_else(|| panic!("missing ancestor metadata rule: {meta_rule}"));
            assert!(
                deny_state_idx < meta_idx,
                "ancestor metadata allow must come AFTER parent deny: {meta_rule}"
            );
        }

        // Account cage allow (and its aliases) must come AFTER all denies.
        for expected_cage in [
            "/Users/alice/.local/state/berth/cages/acct-0123456789abcdef",
            "/private/Users/alice/.local/state/berth/cages/acct-0123456789abcdef",
            "/System/Volumes/Data/Users/alice/.local/state/berth/cages/acct-0123456789abcdef",
        ] {
            let allow_rule = format!("(allow file-read* file-write* (subpath \"{expected_cage}\"))");
            let allow_idx = sbpl
                .find(&allow_rule)
                .unwrap_or_else(|| panic!("missing account cage allow rule: {allow_rule}"));
            assert!(
                deny_state_idx < allow_idx,
                "account cage allow must come AFTER state dir deny: {allow_rule}"
            );
        }

        assert!(sbpl.contains("(deny system-privilege)"));
        assert!(sbpl.contains("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))"));
    }

    #[test]
    fn tool_port_emits_exact_loopback_rule_when_nonzero_and_omits_when_zero() {
        let spec_zero = sample_spec();
        let sbpl_zero = build_seatbelt_profile(&spec_zero).expect("build profile without tool_port");
        assert_eq!(
            sbpl_zero
                .matches("(allow network-outbound (remote tcp \"localhost:")
                .count(),
            2,
            "zero tool_port must emit only shim_port and proxy_port rules"
        );
        assert!(!sbpl_zero.contains("localhost:*"));
        assert!(!sbpl_zero.contains("127.0.0.1"));

        let mut spec_tool = sample_spec();
        spec_tool.tool_port = 41003;
        let sbpl_tool = build_seatbelt_profile(&spec_tool).expect("build profile with tool_port");
        let deny_net_idx = sbpl_tool.find("(deny network*)").unwrap();
        let allow_tool_rule = "(allow network-outbound (remote tcp \"localhost:41003\"))";
        let allow_tool_idx = sbpl_tool
            .find(allow_tool_rule)
            .expect("missing exact tool_port allow rule");
        assert!(
            deny_net_idx < allow_tool_idx,
            "(deny network*) must precede tool_port allow rule"
        );
        assert_eq!(
            sbpl_tool
                .matches("(allow network-outbound (remote tcp \"localhost:")
                .count(),
            3
        );
        assert!(
            !sbpl_tool.contains("localhost:*"),
            "setting tool_port must never emit wildcard localhost:*"
        );
        assert!(!sbpl_tool.contains("127.0.0.1"));

        // When allow_localhost is enabled, wildcard covers loopback and per-port tool rule is omitted.
        let mut spec_lo = spec_tool;
        spec_lo.allow_localhost = true;
        let sbpl_lo = build_seatbelt_profile(&spec_lo).expect("build allow_localhost profile");
        assert!(sbpl_lo.contains("(allow network-outbound (remote tcp \"localhost:*\"))"));
        assert!(!sbpl_lo.contains(allow_tool_rule));
    }

    #[test]
    fn tool_port_does_not_duplicate_when_equal_to_shim_or_proxy_port() {
        let mut same_as_shim = sample_spec();
        same_as_shim.tool_port = same_as_shim.shim_port;
        let sbpl_shim = build_seatbelt_profile(&same_as_shim).expect("tool_port == shim_port");
        assert_eq!(
            sbpl_shim
                .matches("(allow network-outbound (remote tcp \"localhost:41001\"))")
                .count(),
            1
        );
        assert_eq!(
            sbpl_shim
                .matches("(allow network-outbound (remote tcp \"localhost:")
                .count(),
            2
        );

        let mut same_as_proxy = sample_spec();
        same_as_proxy.tool_port = same_as_proxy.proxy_port;
        let sbpl_proxy = build_seatbelt_profile(&same_as_proxy).expect("tool_port == proxy_port");
        assert_eq!(
            sbpl_proxy
                .matches("(allow network-outbound (remote tcp \"localhost:41002\"))")
                .count(),
            1
        );
        assert_eq!(
            sbpl_proxy
                .matches("(allow network-outbound (remote tcp \"localhost:")
                .count(),
            2
        );
    }

    #[test]
    fn allow_localhost_permits_loopback_wildcard_and_respects_security_server_flag() {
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

        assert!(deny_net < bind_lo);
        assert!(bind_lo < in_lo);
        assert!(in_lo < out_lo);
        assert!(!sbpl.contains("com.apple.SecurityServer"));
    }

    #[test]
    fn custom_berth_config_and_state_dirs_still_deny_default_and_legacy_dirs() {
        let mut spec = sample_spec();
        spec.berth_config_dir = PathBuf::from("/tmp/custom-berth-config");
        spec.berth_state_dir = PathBuf::from("/var/tmp/custom-berth-state");
        spec.account_cage_dir = PathBuf::from("/Users/Shared/.berth/c/acct-custom");

        let sbpl = build_seatbelt_profile(&spec).expect("custom dir profile");
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/tmp/custom-berth-config\"))"));
        assert!(
            sbpl.contains("(deny file-read* file-write* (subpath \"/private/tmp/custom-berth-config\"))")
        );
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/var/tmp/custom-berth-state\"))"));
        assert!(
            sbpl.contains("(deny file-read* file-write* (subpath \"/private/var/tmp/custom-berth-state\"))")
        );
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.config/berth\"))"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.local/state/berth\"))"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.config/ags\"))"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.local/state/ags\"))"));

        let deny_shared = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/Shared/.berth\"))")
            .unwrap();
        let allow_cage = sbpl
            .find("(allow file-read* file-write* (subpath \"/Users/Shared/.berth/c/acct-custom\"))")
            .unwrap();
        assert!(deny_shared < allow_cage);
    }

    #[test]
    fn escapes_backslashes_and_quotes_in_paths() {
        let mut spec = sample_spec();
        spec.real_home = PathBuf::from(r#"/Users/al"ice\home/"#);
        spec.account_cage_dir = PathBuf::from(r#"/Users/Shared/.berth/c/dir"with\slash/"#);

        let sbpl = build_seatbelt_profile(&spec).expect("escaped profile");
        assert!(sbpl.contains(
            r#"(deny file-read* file-write* (subpath "/Users/al\"ice\\home/.claude"))"#
        ));
        assert!(sbpl.contains(
            r#"(deny file-read* file-write* (subpath "/private/Users/al\"ice\\home/.claude"))"#
        ));
        assert!(sbpl.contains(
            r#"(deny file-read* file-write* (subpath "/System/Volumes/Data/Users/al\"ice\\home/.claude"))"#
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
                "expected rejection for real_home {:?}",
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
        }
    }

    #[test]
    fn non_users_real_home_omits_private_users_companion() {
        let mut spec = sample_spec();
        spec.real_home = PathBuf::from("/opt/custom/home");
        spec.berth_config_dir = PathBuf::from("/opt/berth/config");
        spec.berth_state_dir = PathBuf::from("/opt/berth/state");
        spec.account_cage_dir = PathBuf::from("/opt/berth/state/cages/acct-1");

        let sbpl = build_seatbelt_profile(&spec).expect("non-Users home profile");
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/opt/custom/home/.claude\"))"));
        assert!(!sbpl.contains("/private/opt/custom/home"));
        assert!(!sbpl.contains("/System/Volumes/Data/opt/custom/home"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_launcher_fails_closed() {
        let spec = sample_spec();
        let err = launch_in_macos_seatbelt(MacOsLaunchRequest {
            seatbelt: &spec,
            program: Path::new("/bin/echo"),
            args: &[],
            cwd: Path::new("/tmp"),
            env_set: &[],
            env_remove: &[],
            shim: None,
            auto_rebind: false,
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
            account_cage_dir: cage_dir.clone(),
            berth_config_dir: cfg_dir,
            berth_state_dir: state_dir.clone(),
            shim_port: 41001,
            proxy_port: 41002,
            tool_port: 0,
            allow_localhost: false,
            deny_security_server: true,
            ro_shared_paths: Vec::new(),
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

    #[test]
    fn ro_shared_paths_emits_read_only_allows_after_denies_without_granting_write() {
        let mut spec = sample_spec();
        spec.ro_shared_paths = vec![
            PathBuf::from("/Users/alice/.claude/CLAUDE.md"),
            PathBuf::from("/Users/alice/.claude/skills"),
        ];
        let sbpl = build_seatbelt_profile(&spec).expect("build profile with ro_shared_paths");
        let deny_claude_idx = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/alice/.claude\"))")
            .expect("host .claude deny must remain present");
        let ro_skills = "(allow file-read* (subpath \"/Users/alice/.claude/skills\"))";
        let ro_skills_idx = sbpl.find(ro_skills).expect("ro skills allow missing");
        assert!(deny_claude_idx < ro_skills_idx);
        assert!(sbpl.contains("(allow file-read* (subpath \"/Users/alice/.claude/CLAUDE.md\"))"));
        assert!(
            !sbpl.contains("(allow file-read* file-write* (subpath \"/Users/alice/.claude/skills\"))"),
            "shared workflow assets must NEVER be granted file-write*"
        );
        assert!(
            !sbpl.contains(".credentials.json"),
            "credentials must never be allowlisted"
        );
    }
}
