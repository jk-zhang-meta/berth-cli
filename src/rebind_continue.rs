//! State-aware cross-cage rebind inspection, clean transcript-only migration,
//! and per-agent continuation planning for `bh --auto-rebind`.
//!
//! When an upstream `409 cage_rebind_required` forces a cross-cohort Cage switch
//! mid-run (e.g. Singapore -> US West), this module:
//! 1. Inspects the old Cage's on-disk session & goal state (`claude`, `codex`,
//!    `grok`, `agy`) without leaking any identity files (`.claude.json`,
//!    `installation_id`, `auth.json`, `antigravity-oauth-token`).
//! 2. Classifies the exact interruption state into one of 7 states so `bh`
//!    knows *precisely* what to send (or when NOT to auto-continue, e.g.
//!    human-blocked goals, pending `AskUserQuestion`, or plan approvals).
//! 3. Copies ONLY the pure session transcript (+ single-thread goal row) into
//!    the new account's isolated Cage home.
//! 4. Builds the exact valid CLI argv to resume and continue seamlessly.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use crate::cage_fs::AccountCageHome;
use crate::providers::claude_code::project_dir_key;

/// Exact Codex `thread_goals` row identity & revision observed during post-409 inspection.
/// Next-attempt migration binds automatic `active` promotion strictly to this snapshot so an
/// intervening pause, completion, or goal replacement can NEVER be overwritten!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedCodexGoal {
    pub goal_id: String,
    pub status: String,
    pub updated_at_ms: i64,
}

/// Exhaustive interruption state detected in the old Cage right after a
/// `409 cage_rebind_required` stops an agent attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionInterruptState {
    /// Active autonomous `/goal` loop (active, interrupted, usage-limited, or
    /// auto-paused during this run).
    ActiveGoal {
        objective: Option<String>,
        source: &'static str,
        codex_goal_rev: Option<InspectedCodexGoal>,
    },
    /// Blocked on human decision, user-paused goal, pending `AskUserQuestion`,
    /// or pending plan approval. MUST NOT auto-send `go on` or approve!
    HumanBlockedOrPaused { reason: String },
    /// Local tool(s) finished and persisted `tool_result` / `function_call_output`,
    /// then the follow-up LLM turn hit `409`.
    MidToolLoop { tool_name: Option<String> },
    /// The user's prompt was already persisted to the transcript, then the
    /// initial LLM call hit `409` before any assistant response arrived.
    PendingUserPromptPersisted { prompt_preview: Option<String> },
    /// Failed before any session file was written to disk in the old Cage
    /// (typically Turn 1 pre-persistence). Replay original argv verbatim.
    Turn1Unpersisted,
    /// Interrupted mid-task after an assistant message or `turn_aborted`.
    MidTaskInterrupted,
    /// Session exited cleanly with no active interruption.
    CompletedIdle,
}

/// Snapshot of the latest session discovered in the old Cage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedCageSession {
    pub agent: String,
    pub session_id: Option<String>,
    pub session_path: Option<PathBuf>,
    pub state: SessionInterruptState,
}

/// Concrete action `bh` should take when relaunching in the new Cage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContinuationDecision {
    pub should_auto_continue: bool,
    pub replay_original_args: bool,
    pub continuation_prompt: Option<String>,
    pub uses_slash_goal_resume: bool,
    pub reason: String,
}

/// Pre-launch snapshot of Codex `paused`/`blocked` goals before this launch began.
/// Distinguishes `known = true` (source DB genuinely absent or cleanly inspected) from
/// `known = false` (snapshot or SQLite inspection failed at launch start) so an unknown
/// pre-launch state NEVER allows automatic activation of a `paused`/`blocked` goal!
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreLaunchCodexGoals {
    pub known: bool,
    pub paused_or_blocked: BTreeSet<String>,
}

impl PreLaunchCodexGoals {
    pub fn known(paused_or_blocked: BTreeSet<String>) -> Self {
        Self {
            known: true,
            paused_or_blocked,
        }
    }

    pub fn known_empty() -> Self {
        Self {
            known: true,
            paused_or_blocked: BTreeSet::new(),
        }
    }

    pub fn unknown() -> Self {
        Self {
            known: false,
            paused_or_blocked: BTreeSet::new(),
        }
    }

    pub fn allows_auto_activation(&self, thread_id: &str) -> bool {
        self.known && !self.paused_or_blocked.contains(thread_id)
    }
}

/// Snapshots `thread_id`s whose Codex goal was ALREADY `paused` or `blocked`
/// BEFORE this launch started, so we never auto-resume a user-paused or
/// pre-existing human-blocked goal during rebind.
///
/// Security: NEVER calls `rusqlite::Connection::open` on a writable cage pathname.
/// Copies `goals_1.sqlite` (+ `-wal` / `-journal`) strictly through kernel-pinned `dir_fd`
/// reads into a private `0700`/`0600` host `TempDir` before opening SQLite. Any snapshot or
/// query failure returns `PreLaunchCodexGoals::unknown()` so rebind fails closed and NEVER
/// reactivates a previously user-paused goal!
pub fn snapshot_codex_paused_goals(codex_home: &Path) -> PreLaunchCodexGoals {
    let staged = match stage_codex_sqlite_readonly(codex_home) {
        Ok(Some(s)) => s,
        Ok(None) => return PreLaunchCodexGoals::known_empty(),
        Err(_) => return PreLaunchCodexGoals::unknown(),
    };
    let (_staged_tmp, conn) = staged;
    let has_table = match conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'thread_goals')",
        [],
        |r| r.get::<_, i64>(0),
    ) {
        Ok(v) => v != 0,
        Err(_) => return PreLaunchCodexGoals::unknown(),
    };
    if !has_table {
        return PreLaunchCodexGoals::known_empty();
    }
    let Ok(mut stmt) = conn
        .prepare("SELECT thread_id FROM thread_goals WHERE LOWER(status) IN ('paused', 'blocked')")
    else {
        return PreLaunchCodexGoals::unknown();
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) else {
        return PreLaunchCodexGoals::unknown();
    };
    let mut out = BTreeSet::new();
    for row in rows {
        match row {
            Ok(tid) => {
                out.insert(tid);
            }
            Err(_) => return PreLaunchCodexGoals::unknown(),
        }
    }
    PreLaunchCodexGoals::known(out)
}

/// Evidence collected around an interrupted Grok launch so automatic rebind migration NEVER
/// claims a sibling Grok conversation (even when the interrupted launch had zero persisted
/// updates and a sibling started and finished during our launch window!).
#[derive(Debug, Clone, Default)]
pub struct GrokLaunchEvidence {
    /// Explicit `--resume <id>` / `-r <id>` passed on CLI argv, if any.
    pub explicit_resume_id: Option<String>,
    /// Non-interactive prompt text (`-p` / `--prompt`) passed on CLI argv, if any.
    pub expected_prompt: Option<String>,
    /// Existing Grok session directory IDs present BEFORE this launch began.
    pub pre_launch_session_ids: BTreeSet<String>,
    /// True if pre-launch session directory scanning encountered an I/O or metadata error
    /// (making the pre-launch set incomplete, so we must fail closed without explicit --resume).
    pub pre_launch_scan_indeterminate: bool,
    /// True if another sibling Grok process was concurrently active in this cage at launch
    /// start, started/finished during our launch window, or guard acquisition failed!
    pub sibling_launch_overlapped: bool,
}

/// Host-only per-cage active launch lockfile + monotonic epoch guard
/// (`<cage_root>/.active-launches/<agent>-<id>.lock` + `<agent>.epoch`, never mounted inside guest).
/// Tracks BOTH concurrent live locks AND a monotonic per-cage launch generation counter so a
/// sibling launch that starts AND finishes completely between launch start and rebind inspection
/// STILL flips `sibling_overlapped() == true`!
pub struct CageActiveLaunchGuard {
    lock_dir: PathBuf,
    lock_path: PathBuf,
    epoch_path: PathBuf,
    agent_prefix: String,
    my_epoch: u64,
    _file: fs::File,
    overlapped_at_start: bool,
}

fn bump_launch_epoch(lock_dir: &Path, agent: &str) -> Option<(PathBuf, u64, fs::File)> {
    let meta_lock_path = lock_dir.join(format!("{agent}.meta.lock"));
    let mut meta_opts = fs::OpenOptions::new();
    meta_opts
        .read(true)
        .write(true)
        .create(true)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        meta_opts.mode(0o600);
    }
    let meta_lock = meta_opts.open(&meta_lock_path).ok()?;
    meta_lock.lock().ok()?;
    let epoch_path = lock_dir.join(format!("{agent}.epoch"));
    let prev = fs::read_to_string(&epoch_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = prev.saturating_add(1);
    let tmp_epoch = lock_dir.join(format!(
        ".{agent}.epoch.tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    crate::cage_fs::write_private_file_0600(&tmp_epoch, format!("{next}\n").as_bytes()).ok()?;
    if fs::rename(&tmp_epoch, &epoch_path).is_err() {
        let _ = fs::remove_file(&tmp_epoch);
        return None;
    }
    Some((epoch_path, next, meta_lock))
}

fn read_launch_epoch(epoch_path: &Path) -> Option<u64> {
    fs::read_to_string(epoch_path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

impl CageActiveLaunchGuard {
    pub fn acquire(cage_root_dir: &Path, agent: &str) -> Option<Self> {
        let lock_dir = cage_root_dir.join(".active-launches");
        crate::cage_fs::create_private_dir_all_0700(&lock_dir).ok()?;
        let (epoch_path, my_epoch, _meta_lock) = bump_launch_epoch(&lock_dir, agent)?;
        let agent_prefix = format!("{agent}-");
        let lock_path = lock_dir.join(format!(
            "{agent_prefix}{}.lock",
            uuid::Uuid::new_v4().simple()
        ));
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path).ok()?;
        file.lock().ok()?;
        let overlapped_at_start =
            has_other_active_launch_lock(&lock_dir, &agent_prefix, &lock_path);
        drop(_meta_lock);
        Some(Self {
            lock_dir,
            lock_path,
            epoch_path,
            agent_prefix,
            my_epoch,
            _file: file,
            overlapped_at_start,
        })
    }

    pub fn sibling_overlapped(&self) -> bool {
        if self.overlapped_at_start
            || has_other_active_launch_lock(&self.lock_dir, &self.agent_prefix, &self.lock_path)
        {
            return true;
        }
        // If ANY sibling started (even if it already exited and deleted its lock file)
        // or the epoch counter cannot be read, fail CLOSED!
        read_launch_epoch(&self.epoch_path) != Some(self.my_epoch)
    }
}

impl Drop for CageActiveLaunchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn has_other_active_launch_lock(lock_dir: &Path, agent_prefix: &str, self_path: &Path) -> bool {
    // Fail CLOSED on any unreadable lock directory, entry enumeration error, non-NotFound
    // lock-file open error, or non-WouldBlock flock error so incomplete visibility can NEVER
    // be mistaken for absence of a concurrent sibling launch!
    let rd = match fs::read_dir(lock_dir) {
        Ok(rd) => rd,
        Err(_) => return true,
    };
    for ent_res in rd {
        let ent = match ent_res {
            Ok(e) => e,
            Err(_) => return true,
        };
        let p = ent.path();
        if p == self_path {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            return true;
        };
        if !name.starts_with(agent_prefix) || !name.ends_with(".lock") {
            continue;
        }
        match fs::OpenOptions::new().read(true).write(true).open(&p) {
            Ok(f) => match f.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) => return true,
                Ok(()) => {
                    // Stale unlinked/crashed lock file: drop cleanly without treating as live.
                    drop(f);
                }
                Err(std::fs::TryLockError::Error(_)) => return true,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Sibling lock vanished concurrently (exited; its launch already bumped epoch).
                continue;
            }
            Err(_) => return true,
        }
    }
    false
}

/// Read-only check for whether ANY live `CageActiveLaunchGuard` is currently active under
/// `<cage_root>/.active-launches`. Returns `false` when the directory does not exist or
/// contains only stale/unlocked lock files; fails CLOSED (`true`) on symlinked/unreadable
/// lock directories or unexpected lock errors.
pub fn has_any_active_launch(cage_root: &Path) -> bool {
    let lock_dir = cage_root.join(".active-launches");
    match fs::symlink_metadata(&lock_dir) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
        Ok(_) => return true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    }
    let rd = match fs::read_dir(&lock_dir) {
        Ok(rd) => rd,
        Err(_) => return true,
    };
    for ent_res in rd {
        let ent = match ent_res {
            Ok(e) => e,
            Err(_) => return true,
        };
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            return true;
        };
        if !name.ends_with(".lock") {
            continue;
        }
        match fs::OpenOptions::new().read(true).write(true).open(&p) {
            Ok(f) => match f.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) => return true,
                Ok(()) => drop(f),
                Err(std::fs::TryLockError::Error(_)) => return true,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        }
    }
    false
}

fn cage_root_for_home(old_home: &Path) -> Option<&Path> {
    if old_home.file_name().and_then(|n| n.to_str()) == Some("home") {
        old_home.parent()
    } else {
        None
    }
}

fn is_untouched_synced_host_candidate(old_home: &Path, candidate: &Path) -> bool {
    let Some(cage_root) = cage_root_for_home(old_home) else {
        return false;
    };
    crate::session_hub::is_untouched_synced_host_file(cage_root, old_home, candidate)
}

/// Canonical per-account cage home environment variables for all stock CLIs.
/// - Claude: `CLAUDE_CONFIG_DIR = <cage_home>/.claude`
/// - Codex: `CODEX_HOME = <cage_home>/.codex`
/// - Gemini / Antigravity: `GEMINI_CLI_HOME = <cage_home>` (Gemini CLI appends `.gemini`)
///   alongside `GEMINI_HOME = <cage_home>/.gemini`
/// - Grok: `GROK_HOME = <cage_home>/.grok`
pub fn cage_agent_home_env(cage_home: &Path) -> [(&'static str, PathBuf); 5] {
    [
        ("CLAUDE_CONFIG_DIR", cage_home.join(".claude")),
        ("CODEX_HOME", cage_home.join(".codex")),
        ("GEMINI_CLI_HOME", cage_home.to_path_buf()),
        ("GEMINI_HOME", cage_home.join(".gemini")),
        ("GROK_HOME", cage_home.join(".grok")),
    ]
}

/// Normalizes a virtual or host workspace path into its canonical lexical form
/// (collapsing `.` / redundant slashes, stripping trailing `/` except `"/"`, and
/// collapsing macOS APFS firmlink/private prefixes `/System/Volumes/Data/Users/...`
/// and `/private/Users/...` onto `/Users/...`, `/private/tmp/...` -> `/tmp/...`,
/// `/private/var/...` -> `/var/...`).
fn canonicalize_workspace_virtual_path(path: &Path) -> PathBuf {
    let lex = crate::cage_fs::normalize_lexical(path);
    let raw = lex.to_string_lossy();
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw.as_ref()
    };
    if let Some(rest) = trimmed.strip_prefix("/System/Volumes/Data/Users/") {
        return PathBuf::from(format!("/Users/{rest}"));
    }
    if trimmed == "/System/Volumes/Data/Users" {
        return PathBuf::from("/Users");
    }
    if let Some(rest) = trimmed.strip_prefix("/private/Users/") {
        return PathBuf::from(format!("/Users/{rest}"));
    }
    if trimmed == "/private/Users" {
        return PathBuf::from("/Users");
    }
    if let Some(rest) = trimmed.strip_prefix("/private/tmp/") {
        return PathBuf::from(format!("/tmp/{rest}"));
    }
    if trimmed == "/private/tmp" {
        return PathBuf::from("/tmp");
    }
    if let Some(rest) = trimmed.strip_prefix("/private/var/") {
        return PathBuf::from(format!("/var/{rest}"));
    }
    if trimmed == "/private/var" {
        return PathBuf::from("/var");
    }
    PathBuf::from(trimmed)
}

/// Returns the deduplicated list of exact equivalent workspace paths for Claude
/// project-key lookup across canonical projected virtual directories
/// (`/home/dev/...`, `/mnt/<letter>/Users/dev/...`, `/Users/Shared/dev/...`),
/// legacy `/workspace/...`, and macOS APFS firmlink/private aliases.
fn equivalent_workspace_paths(workspace: &Path) -> Vec<PathBuf> {
    let canonical = canonicalize_workspace_virtual_path(workspace);
    let mut out = vec![canonical.clone()];
    let raw_lex = crate::cage_fs::normalize_lexical(workspace);
    if !out.contains(&raw_lex) {
        out.push(raw_lex);
    }
    let s = canonical.to_string_lossy();
    if let Some(rest) = s.strip_prefix("/Users/") {
        for alias in [
            PathBuf::from(format!("/private/Users/{rest}")),
            PathBuf::from(format!("/System/Volumes/Data/Users/{rest}")),
        ] {
            if !out.contains(&alias) {
                out.push(alias);
            }
        }
    } else if let Some(rest) = s.strip_prefix("/tmp/") {
        let alias = PathBuf::from(format!("/private/tmp/{rest}"));
        if !out.contains(&alias) {
            out.push(alias);
        }
    } else if let Some(rest) = s.strip_prefix("/var/") {
        let alias = PathBuf::from(format!("/private/var/{rest}"));
        if !out.contains(&alias) {
            out.push(alias);
        }
    }
    out
}

/// Returns `true` iff `candidate_cwd` matches `workspace` after canonical lexical
/// normalization (supporting `/home/dev/...`, `/mnt/<letter>/Users/dev/...`,
/// `/Users/Shared/dev/...`, backwards-compatible `/workspace/...`, and macOS APFS
/// firmlink aliases while strictly rejecting sibling or nested directories).
fn workspace_paths_match(candidate_cwd: &str, workspace: &Path) -> bool {
    let trimmed = candidate_cwd.trim();
    if trimmed.is_empty() {
        return false;
    }
    canonicalize_workspace_virtual_path(Path::new(trimmed))
        == canonicalize_workspace_virtual_path(workspace)
}

/// Resolves the Grok `sessions/` directory from either a cage home (`<cage_home>`)
/// or a direct `GROK_HOME` path (`<cage_home>/.grok`).
fn resolve_grok_sessions_dir(home_or_grok_home: &Path) -> PathBuf {
    if home_or_grok_home.file_name() == Some(std::ffi::OsStr::new(".grok")) {
        home_or_grok_home.join("sessions")
    } else {
        home_or_grok_home.join(".grok").join("sessions")
    }
}

/// Resolves the Gemini/Antigravity `.gemini` directory from either `GEMINI_CLI_HOME`
/// / cage home (`<cage_home>`) or a direct `GEMINI_HOME` path (`<cage_home>/.gemini`).
fn resolve_gemini_dir(home_or_gemini_home: &Path) -> PathBuf {
    if home_or_gemini_home.file_name() == Some(std::ffi::OsStr::new(".gemini")) {
        home_or_gemini_home.to_path_buf()
    } else {
        home_or_gemini_home.join(".gemini")
    }
}

/// Snapshots existing Grok session directory IDs under `<home_dir>/.grok/sessions/*/*`
/// (or `$GROK_HOME/sessions/*/*`) BEFORE a launch starts AND reports whether directory
/// enumeration was indeterminate (`(session_ids, scan_indeterminate)`). Any non-`NotFound`
/// read_dir / metadata / UTF-8 error marks the scan indeterminate so callers fail CLOSED
/// without explicit `--resume`!
pub fn snapshot_grok_session_ids_checked(home_dir: &Path) -> (BTreeSet<String>, bool) {
    let sessions_dir = resolve_grok_sessions_dir(home_dir);
    snapshot_grok_session_ids_in_sessions_dir(&sessions_dir)
}

/// Snapshots existing Grok session directory IDs directly under a resolved Grok
/// provider root (`<grok_home>/sessions/*/*`, honoring `GROK_HOME`).
pub fn snapshot_grok_session_ids_in_provider_home_checked(
    grok_home: &Path,
) -> (BTreeSet<String>, bool) {
    snapshot_grok_session_ids_in_sessions_dir(&grok_home.join("sessions"))
}

fn snapshot_grok_session_ids_in_sessions_dir(sessions_dir: &Path) -> (BTreeSet<String>, bool) {
    let mut out = BTreeSet::new();
    let ws_dirs = match fs::read_dir(sessions_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (out, false),
        Err(_) => return (out, true),
    };
    for ws_res in ws_dirs {
        let ws_ent = match ws_res {
            Ok(e) => e,
            Err(_) => return (out, true),
        };
        let ws_ft = match ws_ent.file_type() {
            Ok(ft) => ft,
            Err(_) => return (out, true),
        };
        if !ws_ft.is_dir() || ws_ft.is_symlink() {
            continue;
        }
        let sess_dirs = match fs::read_dir(ws_ent.path()) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return (out, true),
        };
        for s_res in sess_dirs {
            let s_ent = match s_res {
                Ok(e) => e,
                Err(_) => return (out, true),
            };
            let s_ft = match s_ent.file_type() {
                Ok(ft) => ft,
                Err(_) => return (out, true),
            };
            if s_ft.is_dir() && !s_ft.is_symlink() {
                match s_ent.file_name().to_str() {
                    Some(name) => {
                        out.insert(name.to_string());
                    }
                    None => return (out, true),
                }
            }
        }
    }
    (out, false)
}

/// Snapshots existing Grok session directory IDs under `<home_dir>/.grok/sessions/*/*`.
pub fn snapshot_grok_session_ids(home_dir: &Path) -> BTreeSet<String> {
    snapshot_grok_session_ids_checked(home_dir).0
}

/// Extracts explicit `--resume`/`-r` session ID and non-interactive `-p`/`--prompt` text
/// from Grok CLI arguments to bind interrupted Grok launches positively to their own session.
pub fn extract_grok_launch_evidence_from_args(args: &[String]) -> (Option<String>, Option<String>) {
    let mut resume_id: Option<String> = None;
    let mut prompt: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--resume" || a == "-r" {
            if let Some(v) = args.get(i + 1) {
                if !v.trim().is_empty() && !v.starts_with('-') {
                    resume_id = Some(v.trim().to_string());
                }
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--resume=") {
            if !rest.trim().is_empty() {
                resume_id = Some(rest.trim().to_string());
            }
        } else if a == "-p" || a == "--prompt" {
            if let Some(v) = args.get(i + 1) {
                if !v.trim().is_empty() {
                    prompt = Some(v.trim().to_string());
                }
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--prompt=") {
            if !rest.trim().is_empty() {
                prompt = Some(rest.trim().to_string());
            }
        }
        i += 1;
    }
    (resume_id, prompt)
}

/// Inspects the old Cage home after a `409 cage_rebind_required` interruption
/// and classifies the exact session + interruption state.
pub fn inspect_cage_session(
    agent: &str,
    old_home: &Path,
    workspace: &Path,
    launch_started_at: Option<SystemTime>,
    pre_launch_codex_paused_goals: &PreLaunchCodexGoals,
) -> DetectedCageSession {
    inspect_cage_session_with_evidence(
        agent,
        old_home,
        workspace,
        launch_started_at,
        pre_launch_codex_paused_goals,
        &GrokLaunchEvidence::default(),
    )
}

/// Inspects the old Cage home with full launch-ownership evidence (including Grok pre-launch
/// session snapshot, explicit `--resume`/prompt binding, and overlapping sibling detection).
pub fn inspect_cage_session_with_evidence(
    agent: &str,
    old_home: &Path,
    workspace: &Path,
    launch_started_at: Option<SystemTime>,
    pre_launch_codex_paused_goals: &PreLaunchCodexGoals,
    grok_evidence: &GrokLaunchEvidence,
) -> DetectedCageSession {
    inspect_cage_session_with_provider_home(
        agent,
        old_home,
        None,
        workspace,
        launch_started_at,
        pre_launch_codex_paused_goals,
        grok_evidence,
    )
}

/// Same as [`inspect_cage_session_with_evidence`], accepting an optional relocated
/// native provider home directory (e.g. `CLAUDE_CONFIG_DIR`, `CLAUDE_HOME`,
/// `CODEX_HOME`, `GROK_HOME`) so host-projected 409 rebind inspection always reads
/// from the exact same provider directory that projection wrote to.
pub fn inspect_cage_session_with_provider_home(
    agent: &str,
    old_home: &Path,
    provider_home_override: Option<&Path>,
    workspace: &Path,
    launch_started_at: Option<SystemTime>,
    pre_launch_codex_paused_goals: &PreLaunchCodexGoals,
    grok_evidence: &GrokLaunchEvidence,
) -> DetectedCageSession {
    let min_mtime = launch_started_at.map(|t| t.checked_sub(Duration::from_secs(2)).unwrap_or(t));
    match agent {
        "claude" => inspect_claude_cage(old_home, provider_home_override, workspace, min_mtime),
        "codex" => inspect_codex_cage(
            old_home,
            provider_home_override,
            workspace,
            min_mtime,
            pre_launch_codex_paused_goals,
        ),
        "grok" => inspect_grok_cage(
            old_home,
            provider_home_override,
            workspace,
            min_mtime,
            grok_evidence,
        ),
        "agy" => inspect_agy_cage(old_home, min_mtime),
        other => DetectedCageSession {
            agent: other.to_string(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::Turn1Unpersisted,
        },
    }
}

/// Decides what continuation command/prompt (if any) to send for each agent
/// and interruption state, honoring every verified CLI contract:
/// - **Grok `ActiveGoal`**: natively expects `/goal resume`.
/// - **Codex `ActiveGoal`**: goal row is migrated as `active` in `goals_1.sqlite`
///   (passing `/goal resume` on CLI argv is NOT parsed as a slash command by
///   Codex — empirically verified against `codex 0.172.0`!), so we pass a clean
///   goal-continuation prompt that immediately drives the active goal loop.
/// - **Claude `ActiveGoal`**: Claude 2.1.330 has `/goal [<condition> | clear]`
///   (NO `/goal resume` — sending `/goal resume` would overwrite the goal
///   condition with `"resume"`!) and auto-restores its Stop hook from the
///   migrated `.jsonl` `goal_status` attachment. So we send a clean goal
///   continuation prompt, NEVER `/goal resume`.
/// - **AGY `ActiveGoal`**: AGY has `/goal` (NO `/goal resume`) and keeps its
///   `goal_stop_hook` inside the migrated trajectory DB. Send `-i`/`-p` goal
///   continuation prompt, NEVER `/goal resume`.
/// - **`HumanBlockedOrPaused`**: NEVER auto-send `go on` or approve; reopen
///   the migrated session in the new Cage and surface the reason to the user.
/// Enforces a post-inspection sibling overlap check while `CageActiveLaunchGuard` is STILL held,
/// closing the interval between pre-inspection sampling and candidate directory enumeration.
pub fn enforce_grok_post_inspect_guard(
    agent: &str,
    detected: &mut DetectedCageSession,
    evidence: &GrokLaunchEvidence,
    post_inspect_overlapped: bool,
) {
    // Unconditionally fail closed on post-inspection overlap (INCLUDING zero-candidate
    // `Turn1Unpersisted` results where `session_id.is_none()`) so overlap detected during
    // inspection can NEVER either cross-copy a sibling OR replay original CLI args!
    if agent == "grok"
        && post_inspect_overlapped
        && evidence.explicit_resume_id.is_none()
        && (detected.session_id.is_some()
            || matches!(detected.state, SessionInterruptState::Turn1Unpersisted))
    {
        detected.session_id = None;
        detected.session_path = None;
        detected.state = SessionInterruptState::HumanBlockedOrPaused {
            reason: "concurrent sibling Grok launch overlapped during inspection without explicit --resume; refusing cross-account session copy or replay".into(),
        };
    }
}

pub fn decide_continuation(agent: &str, detected: &DetectedCageSession) -> ContinuationDecision {
    match &detected.state {
        SessionInterruptState::ActiveGoal {
            objective, source, ..
        } => {
            if agent == "grok" {
                ContinuationDecision {
                    should_auto_continue: true,
                    replay_original_args: false,
                    continuation_prompt: Some("/goal resume".to_string()),
                    uses_slash_goal_resume: true,
                    reason: format!(
                        "active goal detected ({source}); resuming natively via `/goal resume`"
                    ),
                }
            } else {
                let obj_hint = objective
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        let clipped = clip_chars(s, 160);
                        format!(" ({clipped})")
                    })
                    .unwrap_or_default();
                ContinuationDecision {
                    should_auto_continue: true,
                    replay_original_args: false,
                    continuation_prompt: Some(format!(
                        "The previous turn was interrupted during an account/region switch while working toward the active goal{obj_hint}. Continue working toward the goal from the exact point where you left off without repeating completed steps."
                    )),
                    uses_slash_goal_resume: false,
                    reason: format!(
                        "active goal detected ({source}); continuing in new Cage with preserved goal hook/state"
                    ),
                }
            }
        }
        SessionInterruptState::HumanBlockedOrPaused { reason } => ContinuationDecision {
            should_auto_continue: false,
            replay_original_args: false,
            continuation_prompt: None,
            uses_slash_goal_resume: false,
            reason: format!(
                "auto-continue withheld because session awaits human input ({reason})"
            ),
        },
        SessionInterruptState::MidToolLoop { tool_name } => {
            let tool_note = tool_name
                .as_deref()
                .map(|t| format!(" (`{t}`)"))
                .unwrap_or_default();
            ContinuationDecision {
                should_auto_continue: true,
                replay_original_args: false,
                continuation_prompt: Some(format!(
                    "The previous step was interrupted right after tool execution{tool_note} completed due to an upstream account switch. Inspect the last tool output above and continue the task without repeating already-completed tool calls."
                )),
                uses_slash_goal_resume: false,
                reason: format!(
                    "interrupted mid-tool-loop after tool result{tool_note}; resuming with tool-aware continuation"
                ),
            }
        }
        SessionInterruptState::PendingUserPromptPersisted { .. } => ContinuationDecision {
            should_auto_continue: true,
            replay_original_args: false,
            continuation_prompt: Some(
                "The previous turn was interrupted before you could respond due to an upstream account switch. Proceed with the pending user request directly above."
                    .to_string(),
            ),
            uses_slash_goal_resume: false,
            reason: "pending user prompt already persisted in transcript; resuming without duplicating prompt"
                .to_string(),
        },
        SessionInterruptState::Turn1Unpersisted => ContinuationDecision {
            should_auto_continue: true,
            replay_original_args: true,
            continuation_prompt: None,
            uses_slash_goal_resume: false,
            reason: "interrupted before any session file was persisted; replaying original CLI arguments in new Cage"
                .to_string(),
        },
        SessionInterruptState::MidTaskInterrupted => ContinuationDecision {
            should_auto_continue: true,
            replay_original_args: false,
            continuation_prompt: Some(
                "The session was interrupted mid-task due to an upstream account switch. Inspect current workspace state if needed and continue from where you left off without redoing completed work."
                    .to_string(),
            ),
            uses_slash_goal_resume: false,
            reason: "interrupted mid-task; resuming session with workspace-aware continuation"
                .to_string(),
        },
        SessionInterruptState::CompletedIdle => ContinuationDecision {
            should_auto_continue: false,
            replay_original_args: false,
            continuation_prompt: None,
            uses_slash_goal_resume: false,
            reason: "session already idle/completed".to_string(),
        },
    }
}

/// Copies ONLY pure session transcript artifacts (+ single-thread goal row)
/// from `old_home` into `new_home` (supporting both Linux/WSL2 cages and macOS
/// native account cages under `/Users/Shared/.berth/c/<hash>`).
///
/// Security guarantee: NEVER copies `.claude.json` (`userID`/`anonymousId`),
/// `.codex/installation_id`, `.codex/auth.json`, `.codex/thread-writer-locks`,
/// `.gemini/antigravity-cli/antigravity-oauth-token`, `.gemini/oauth_creds.json`,
/// `.gemini/google_accounts.json`, or `.grok` auth files.
pub fn migrate_session_for_rebind(
    agent: &str,
    old_home: &AccountCageHome,
    new_home: &AccountCageHome,
    detected: &DetectedCageSession,
) -> Result<Option<String>> {
    let mut copy = detected.clone();
    migrate_session_for_rebind_checked(agent, old_home, new_home, &mut copy)
}

/// Revalidates a Codex `ActiveGoal` row revision against `codex_home` immediately
/// before constructing automatic 409 rebind continuation arguments (used by
/// host-authoritative projection rebind, which does not copy cage directories).
///
/// Strictly read-only on native `goals_1.sqlite`: NEVER mutates or reactivates a
/// natively paused/blocked/completed goal! Downgrades `detected.state` to
/// `HumanBlockedOrPaused` whenever the goal is paused, blocked, complete,
/// removed, or replaced (including a goal paused natively after launch and
/// before 409 inspection).
pub fn revalidate_codex_goal_for_rebind(
    codex_home: &Path,
    session_id: &str,
    detected: &mut DetectedCageSession,
) -> Result<()> {
    if let SessionInterruptState::ActiveGoal {
        source,
        codex_goal_rev,
        ..
    } = &detected.state
    {
        let expect_goal_row = source.contains("goals_1.sqlite");
        if !expect_goal_row {
            return Ok(());
        }
        let expected_rev = codex_goal_rev.clone();
        let live_row = read_codex_goal_row(codex_home, session_id)?;
        let Some(live) = live_row else {
            detected.state = SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "Codex `/goal` row for thread `{session_id}` disappeared from native goals_1.sqlite before rebind; withholding auto-continue"
                ),
            };
            return Ok(());
        };
        let live_status = live.status.to_ascii_lowercase();
        if !matches!(
            live_status.as_str(),
            "active" | "usage_limited" | "budget_limited"
        ) {
            detected.state = SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "Codex `/goal` in native goals_1.sqlite is `{}` (not active); preserving native status and withholding auto-continue",
                    live.status
                ),
            };
            return Ok(());
        }
        if let Some(exp) = expected_rev
            && (live.goal_id != exp.goal_id
                || !live.status.eq_ignore_ascii_case(&exp.status)
                || live.updated_at_ms != exp.updated_at_ms)
        {
            detected.state = SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "Codex `/goal` changed between inspection and rebind (was id={} status={} rev={}, now id={} status={} rev={}); withholding auto-continue",
                    exp.goal_id,
                    exp.status,
                    exp.updated_at_ms,
                    live.goal_id,
                    live.status,
                    live.updated_at_ms
                ),
            };
        }
    }
    Ok(())
}

/// Migrates session artifacts across cages AND downgrades `detected.state` to
/// `HumanBlockedOrPaused` if a Codex goal row changed (paused, completed, or replaced)
/// between inspection and migration, so callers never auto-continue a mutated goal!
pub fn migrate_session_for_rebind_checked(
    agent: &str,
    old_home: &AccountCageHome,
    new_home: &AccountCageHome,
    detected: &mut DetectedCageSession,
) -> Result<Option<String>> {
    let Some(sid) = detected.session_id.clone() else {
        return Ok(None);
    };
    if old_home.home_dir == new_home.home_dir {
        // Same cage directory (rare): still verify Codex goal row revision before activating.
        if agent == "codex"
            && let SessionInterruptState::ActiveGoal {
                source,
                codex_goal_rev,
                ..
            } = &detected.state
        {
            let expect_goal_row = source.contains("goals_1.sqlite");
            let expected_rev = codex_goal_rev.clone();
            if let Some(withheld_reason) = migrate_codex_goal_row(
                &old_home.home_dir.join(".codex"),
                &new_home.home_dir.join(".codex"),
                &sid,
                true,
                expect_goal_row,
                expected_rev.as_ref(),
            )? {
                detected.state = SessionInterruptState::HumanBlockedOrPaused {
                    reason: withheld_reason,
                };
            }
        }
        return Ok(Some(sid));
    }

    let Some(src_path) = detected.session_path.as_deref() else {
        return Ok(None);
    };
    if is_symlink(src_path) {
        anyhow::bail!(
            "refusing to migrate symlinked session artifact {}",
            src_path.display()
        );
    }

    match agent {
        "claude" => {
            let rel = src_path.strip_prefix(&old_home.home_dir).with_context(|| {
                format!(
                    "claude session {} is outside old cage home {}",
                    src_path.display(),
                    old_home.home_dir.display()
                )
            })?;
            copy_cage_file_anchored(&old_home.home_dir, src_path, &new_home.home_dir, rel)?;
            Ok(Some(sid))
        }
        "codex" => {
            let rel = src_path.strip_prefix(&old_home.home_dir).with_context(|| {
                format!(
                    "codex rollout {} is outside old cage home {}",
                    src_path.display(),
                    old_home.home_dir.display()
                )
            })?;
            copy_cage_file_anchored(&old_home.home_dir, src_path, &new_home.home_dir, rel)?;
            let (activate_goal, expect_goal_row, expected_rev) = match &detected.state {
                SessionInterruptState::ActiveGoal {
                    source,
                    codex_goal_rev,
                    ..
                } => (
                    true,
                    source.contains("goals_1.sqlite"),
                    codex_goal_rev.clone(),
                ),
                _ => (false, false, None),
            };
            if let Some(withheld_reason) = migrate_codex_goal_row(
                &old_home.home_dir.join(".codex"),
                &new_home.home_dir.join(".codex"),
                &sid,
                activate_goal,
                expect_goal_row,
                expected_rev.as_ref(),
            )? {
                detected.state = SessionInterruptState::HumanBlockedOrPaused {
                    reason: withheld_reason,
                };
            }
            Ok(Some(sid))
        }
        "grok" => {
            // `src_path` is `.../.grok/sessions/<cwd>/<uuid>/updates.jsonl`.
            let src_dir = src_path.parent().context("grok session dir missing")?;
            let rel_dir = src_dir.strip_prefix(&old_home.home_dir).with_context(|| {
                format!(
                    "grok session dir {} is outside old cage home {}",
                    src_dir.display(),
                    old_home.home_dir.display()
                )
            })?;
            // Allowlist ONLY non-credential session & goal/plan files.
            for rel_file in [
                "updates.jsonl",
                "summary.json",
                "chat_history.jsonl",
                "plan.json",
                "plan_mode.json",
                "goal/state.json",
            ] {
                let s = src_dir.join(rel_file);
                if let Some(bytes) = crate::cage_fs::read_optional_regular_file_under_anchor(
                    &old_home.home_dir,
                    &s,
                    crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
                )? {
                    write_cage_rel_bytes(&new_home.home_dir, &rel_dir.join(rel_file), &bytes)?;
                }
            }
            Ok(Some(sid))
        }
        "agy" => {
            let old_agy = old_home.home_dir.join(".gemini").join("antigravity-cli");
            let rel_db = Path::new(".gemini")
                .join("antigravity-cli")
                .join("conversations")
                .join(format!("{sid}.db"));
            let src_db = old_home.home_dir.join(&rel_db);
            if let Some(bytes) = crate::cage_fs::read_optional_regular_file_under_anchor(
                &old_home.home_dir,
                &src_db,
                crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
            )? {
                write_cage_rel_bytes(&new_home.home_dir, &rel_db, &bytes)?;
            }
            let src_brain = old_agy.join("brain").join(&sid);
            if src_brain.is_dir() && !is_symlink(&src_brain) {
                copy_dir_tree_anchored(&old_home.home_dir, &src_brain, &new_home.home_dir)?;
            }
            Ok(Some(sid))
        }
        _ => Ok(None),
    }
}

/// Builds the exact next CLI argv for `agent` after migrating the session into
/// the new Cage, preserving the user's original execution mode (interactive vs
/// non-interactive `-p`/`exec`) and non-prompt options.
pub fn build_rebind_argv(
    agent: &str,
    original_args: &[String],
    migrated_session_id: Option<&str>,
    decision: &ContinuationDecision,
) -> Vec<String> {
    if decision.replay_original_args {
        return original_args.to_vec();
    }
    let Some(sid) = migrated_session_id.filter(|s| !s.trim().is_empty()) else {
        // When continuation is withheld and no session ID was established (e.g., ambiguous
        // concurrent ownership), NEVER replay the original prompt!
        if !decision.should_auto_continue {
            return Vec::new();
        }
        return original_args.to_vec();
    };
    let prompt = if decision.should_auto_continue {
        decision.continuation_prompt.as_deref()
    } else {
        None
    };

    match agent {
        "claude" => build_claude_rebind_argv(original_args, sid, prompt),
        "codex" => build_codex_rebind_argv(original_args, sid, prompt),
        "grok" => build_grok_rebind_argv(original_args, sid, prompt),
        "agy" => build_agy_rebind_argv(original_args, sid, prompt),
        _ => original_args.to_vec(),
    }
}

// ---------------------------------------------------------------------------
// Per-Agent Session Inspection
// ---------------------------------------------------------------------------

fn inspect_claude_cage(
    old_home: &Path,
    provider_home_override: Option<&Path>,
    workspace: &Path,
    min_mtime: Option<SystemTime>,
) -> DetectedCageSession {
    let anchor = provider_home_override.unwrap_or(old_home);
    let projects = match provider_home_override {
        Some(claude_home) => claude_home.join("projects"),
        None => old_home.join(".claude").join("projects"),
    };
    // Strictly scope transcript lookup to direct `*.jsonl` files inside the launch
    // workspace directory (depth 1, never recursive subdirs or account-wide fallback)
    // so concurrent projects sharing an account can NEVER hijack each other on rebind!
    // Supports canonical projected virtual paths (`/home/dev/...`, `/mnt/<letter>/Users/dev/...`,
    // `/Users/Shared/dev/...`), backwards-compatible `/workspace/...`, and macOS APFS
    // firmlink aliases of the exact same workspace.
    let mut seen_keys = BTreeSet::new();
    let mut candidates = Vec::new();
    for ws_variant in equivalent_workspace_paths(workspace) {
        let key = project_dir_key(&ws_variant);
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let ws_dir = projects.join(&key);
        candidates.extend(matching_direct_files(&ws_dir, min_mtime, |p| {
            p.extension().and_then(|e| e.to_str()) == Some("jsonl")
        }));
    }
    candidates.retain(|p| !is_untouched_synced_host_candidate(old_home, p));
    if candidates.len() > 1 {
        return DetectedCageSession {
            agent: "claude".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "{} concurrent Claude sessions modified in this workspace cage; refusing ambiguous automatic migration (resume manually)",
                    candidates.len()
                ),
            },
        };
    }
    let Some(path) = candidates.into_iter().next() else {
        return DetectedCageSession {
            agent: "claude".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::Turn1Unpersisted,
        };
    };
    let sid = path.file_stem().and_then(|s| s.to_str()).map(String::from);

    let Ok(raw_bytes) = crate::cage_fs::read_regular_file_under_anchor(
        anchor,
        &path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    ) else {
        return DetectedCageSession {
            agent: "claude".into(),
            session_id: sid,
            session_path: Some(path),
            state: SessionInterruptState::MidTaskInterrupted,
        };
    };
    let raw = String::from_utf8_lossy(&raw_bytes);

    let mut active_goal: Option<String> = None;
    let mut pending_human_tools: HashMap<String, String> = HashMap::new();
    let mut last_tool_name: Option<String> = None;
    let mut tool_names_by_id: HashMap<String, String> = HashMap::new();
    let mut last_turn = LastTurnKind::None;

    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let entry_type = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        match entry_type {
            "attachment" => {
                if let Some(att) = v.get("attachment").and_then(|x| x.as_object()) {
                    if att.get("type").and_then(|x| x.as_str()) == Some("goal_status") {
                        let met = att.get("met").and_then(|x| x.as_bool()).unwrap_or(false);
                        if met {
                            active_goal = None;
                        } else if let Some(cond) = att.get("condition").and_then(|x| x.as_str())
                            && !cond.trim().is_empty()
                        {
                            active_goal = Some(cond.trim().to_string());
                        }
                    }
                }
            }
            "system" => {
                if v.get("subtype").and_then(|x| x.as_str()) == Some("local_command") {
                    if let Some(content) = v.get("content").and_then(|x| x.as_str()) {
                        if content.contains("Goal cleared") {
                            active_goal = None;
                        }
                    }
                }
            }
            "assistant" => {
                // Claude Code (e.g. v2.1.283) persists synthetic API error bubbles
                // (`isApiErrorMessage: true` / `API Error: 400 Berth Cage rebind...`)
                // as `type: "assistant"` entries after a tool_result or user prompt.
                // Skip them so they never mask `MidToolLoop` or `PendingUserPromptPersisted`!
                let is_api_err = v
                    .get("isApiErrorMessage")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false)
                    || v.get("error").is_some();
                if is_api_err {
                    continue;
                }
                if let Some(content) = v.pointer("/message/content") {
                    if let Some(arr) = content.as_array() {
                        let mut saw_tool_use = false;
                        let mut only_rebind_err_text = !arr.is_empty();
                        for block in arr {
                            if block.get("type").and_then(|x| x.as_str()) == Some("tool_use") {
                                saw_tool_use = true;
                                only_rebind_err_text = false;
                                let id = block
                                    .get("id")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                let name = block
                                    .get("name")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                if !id.is_empty() && !name.is_empty() {
                                    tool_names_by_id.insert(id.clone(), name.clone());
                                }
                                if is_human_blocking_tool(&name) && !id.is_empty() {
                                    pending_human_tools.insert(id, name);
                                }
                            } else if block.get("type").and_then(|x| x.as_str()) == Some("text") {
                                let txt = block.get("text").and_then(|x| x.as_str()).unwrap_or("");
                                let lower = txt.to_ascii_lowercase();
                                if !lower.contains("cage_rebind_in_progress")
                                    && !lower.contains("berth cage rebind")
                                    && !lower.contains("cage_rebind_required")
                                {
                                    only_rebind_err_text = false;
                                }
                            } else {
                                only_rebind_err_text = false;
                            }
                        }
                        if !saw_tool_use && !only_rebind_err_text {
                            last_turn = LastTurnKind::Assistant;
                        }
                    } else if let Some(s) = content.as_str() {
                        let lower = s.to_ascii_lowercase();
                        if !lower.contains("cage_rebind_in_progress")
                            && !lower.contains("berth cage rebind")
                            && !lower.contains("cage_rebind_required")
                        {
                            last_turn = LastTurnKind::Assistant;
                        }
                    }
                }
            }
            "user" => {
                if let Some(content) = v.pointer("/message/content") {
                    if let Some(arr) = content.as_array() {
                        let mut saw_tool_result = false;
                        let mut text_parts = Vec::new();
                        for block in arr {
                            let bt = block.get("type").and_then(|x| x.as_str()).unwrap_or("");
                            if bt == "tool_result" {
                                saw_tool_result = true;
                                if let Some(tid) = block.get("tool_use_id").and_then(|x| x.as_str())
                                {
                                    pending_human_tools.remove(tid);
                                    if let Some(tn) = tool_names_by_id.get(tid) {
                                        last_tool_name = Some(tn.clone());
                                    }
                                }
                            } else if bt == "text"
                                && let Some(t) = block.get("text").and_then(|x| x.as_str())
                            {
                                text_parts.push(t);
                            }
                        }
                        if saw_tool_result {
                            last_turn = LastTurnKind::ToolResult;
                        } else {
                            let joined = text_parts.join(" ");
                            if !is_synthetic_claude_user_text(&joined) {
                                last_turn =
                                    LastTurnKind::UserPrompt(clip_chars(joined.trim(), 120));
                            }
                        }
                    } else if let Some(s) = content.as_str() {
                        if !is_synthetic_claude_user_text(s) {
                            last_turn = LastTurnKind::UserPrompt(clip_chars(s.trim(), 120));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let state = if let Some((_, tool)) = pending_human_tools.into_iter().next() {
        SessionInterruptState::HumanBlockedOrPaused {
            reason: format!("Claude is waiting for user response to `{tool}`"),
        }
    } else if let Some(cond) = active_goal {
        SessionInterruptState::ActiveGoal {
            objective: Some(cond),
            source: "claude:goal_status",
            codex_goal_rev: None,
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => {
                SessionInterruptState::PendingUserPromptPersisted {
                    prompt_preview: (!preview.is_empty()).then_some(preview),
                }
            }
            LastTurnKind::Assistant | LastTurnKind::None => {
                SessionInterruptState::MidTaskInterrupted
            }
        }
    };

    DetectedCageSession {
        agent: "claude".into(),
        session_id: sid,
        session_path: Some(path),
        state,
    }
}

fn inspect_codex_cage(
    old_home: &Path,
    provider_home_override: Option<&Path>,
    workspace: &Path,
    min_mtime: Option<SystemTime>,
    pre_launch_paused_goals: &PreLaunchCodexGoals,
) -> DetectedCageSession {
    let anchor = provider_home_override.unwrap_or(old_home);
    let codex_home = match provider_home_override {
        Some(dir) => dir.to_path_buf(),
        None => old_home.join(".codex"),
    };
    let sessions_dir = codex_home.join("sessions");
    let mut candidates = matching_files(&sessions_dir, min_mtime, |p| {
        if !p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("rollout-") && n.ends_with(".jsonl"))
        {
            return false;
        }
        // Fail closed when `session_meta.payload.cwd` is missing/unreadable, and require
        // exact workspace cwd match so concurrent sessions under one Git root never cross-migrate.
        let Some(rollout_cwd) = extract_codex_rollout_cwd(anchor, p) else {
            return false;
        };
        workspace_paths_match(&rollout_cwd, workspace)
    });
    candidates.retain(|p| !is_untouched_synced_host_candidate(old_home, p));
    if candidates.len() > 1 {
        return DetectedCageSession {
            agent: "codex".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "{} concurrent Codex sessions modified in this workspace cage; refusing ambiguous automatic migration (resume manually)",
                    candidates.len()
                ),
            },
        };
    }
    let Some(path) = candidates.into_iter().next() else {
        return DetectedCageSession {
            agent: "codex".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::Turn1Unpersisted,
        };
    };

    let Ok(raw_bytes) = crate::cage_fs::read_regular_file_under_anchor(
        anchor,
        &path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    ) else {
        return DetectedCageSession {
            agent: "codex".into(),
            session_id: None,
            session_path: Some(path),
            state: SessionInterruptState::MidTaskInterrupted,
        };
    };
    let raw = String::from_utf8_lossy(&raw_bytes);

    let mut thread_id: Option<String> = None;
    let mut pending_human_calls: HashMap<String, String> = HashMap::new();
    let mut call_names: HashMap<String, String> = HashMap::new();
    let mut last_tool_name: Option<String> = None;
    let mut last_turn = LastTurnKind::None;
    let mut model_set_goal_blocked = false;
    let mut last_task_complete_error_is_rebind = false;

    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let entry_type = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload");
        if entry_type == "session_meta" {
            if let Some(id) = payload
                .and_then(|p| p.get("id").or_else(|| p.get("session_id")))
                .and_then(|x| x.as_str())
                && !id.trim().is_empty()
            {
                thread_id = Some(id.trim().to_string());
            }
            continue;
        }
        if entry_type == "event_msg" {
            if let Some(pl) = payload.and_then(|p| p.as_object())
                && pl.get("type").and_then(|x| x.as_str()) == Some("task_complete")
            {
                let err_msg = pl
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("");
                let lower = err_msg.to_ascii_lowercase();
                last_task_complete_error_is_rebind = lower.contains("cage_rebind_in_progress")
                    || lower.contains("cage_rebind_required")
                    || lower.contains("409 conflict");
            }
            continue;
        }
        if entry_type != "response_item" {
            continue;
        }
        let Some(pl) = payload.and_then(|p| p.as_object()) else {
            continue;
        };
        let pt = pl.get("type").and_then(|x| x.as_str()).unwrap_or("");
        match pt {
            "function_call" | "custom_tool_call" => {
                let cid = pl
                    .get("call_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let name = pl
                    .get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if !cid.is_empty() && !name.is_empty() {
                    call_names.insert(cid.clone(), name.clone());
                }
                if name.eq_ignore_ascii_case("update_goal") {
                    if let Some(st) = extract_update_goal_status(pl.get("arguments")) {
                        model_set_goal_blocked = st.eq_ignore_ascii_case("blocked");
                    }
                }
                if is_human_blocking_tool(&name) && !cid.is_empty() {
                    pending_human_calls.insert(cid, name);
                }
            }
            "function_call_output" | "custom_tool_call_output" => {
                if let Some(cid) = pl.get("call_id").and_then(|x| x.as_str()) {
                    pending_human_calls.remove(cid);
                    if let Some(n) = call_names.get(cid) {
                        last_tool_name = Some(n.clone());
                    }
                }
                last_turn = LastTurnKind::ToolResult;
            }
            "message" => {
                let role = pl.get("role").and_then(|x| x.as_str()).unwrap_or("");
                if role == "assistant" {
                    last_turn = LastTurnKind::Assistant;
                } else if role == "user" {
                    let txt = extract_codex_message_text(pl.get("content"));
                    let trimmed = txt.trim();
                    if !trimmed.is_empty()
                        && !trimmed.starts_with("<environment_context>")
                        && !trimmed.starts_with("<skills_instructions>")
                        && !trimmed.starts_with("<codex_internal_context")
                    {
                        last_turn = LastTurnKind::UserPrompt(clip_chars(trimmed, 120));
                    }
                }
            }
            _ => {}
        }
    }

    // Check `goals_1.sqlite` for native Codex `/goal` state on this thread!
    if let Some(tid) = thread_id.as_deref() {
        let goal_row = match read_codex_goal_row(&codex_home, tid) {
            Ok(row) => row,
            Err(err) => {
                // NEVER suppress source goals_1.sqlite snapshot/read errors into `None`
                // (which would drop `expect_goal_row` and omit an active goal!). Fail closed!
                return DetectedCageSession {
                    agent: "codex".into(),
                    session_id: None,
                    session_path: None,
                    state: SessionInterruptState::HumanBlockedOrPaused {
                        reason: format!(
                            "failed to inspect Codex goals_1.sqlite ({err}); refusing automatic rebind migration"
                        ),
                    },
                };
            }
        };
        if let Some(goal_snap) = goal_row {
            let st_lower = goal_snap.status.to_ascii_lowercase();
            let rev = InspectedCodexGoal {
                goal_id: goal_snap.goal_id,
                status: goal_snap.status,
                updated_at_ms: goal_snap.updated_at_ms,
            };
            let objective = goal_snap.objective;
            match st_lower.as_str() {
                "blocked" => {
                    // Empirically verified on Codex 0.172.0: when an active goal turn fails
                    // with our 409/400 `cage_rebind_in_progress`, Codex's internal goal harness
                    // auto-flips `thread_goals.status` to `blocked` ("Goal stalled (/goal resume)")
                    // WITHOUT the model calling `update_goal(status="blocked")`. Distinguish that
                    // synthetic rebind-induced stall from a genuine pre-launch or model-declared
                    // human block — AND require known pre-launch snapshot state!
                    let rebind_stalled = pre_launch_paused_goals.allows_auto_activation(tid)
                        && !model_set_goal_blocked
                        && last_task_complete_error_is_rebind
                        && pending_human_calls.is_empty();
                    if rebind_stalled {
                        return DetectedCageSession {
                            agent: "codex".into(),
                            session_id: thread_id,
                            session_path: Some(path),
                            state: SessionInterruptState::ActiveGoal {
                                objective: (!objective.trim().is_empty()).then_some(objective),
                                source: "codex:goals_1.sqlite (rebind-stalled)",
                                codex_goal_rev: Some(rev),
                            },
                        };
                    }
                    return DetectedCageSession {
                        agent: "codex".into(),
                        session_id: thread_id,
                        session_path: Some(path),
                        state: SessionInterruptState::HumanBlockedOrPaused {
                            reason: "Codex `/goal` status is `blocked` (awaiting user decision)"
                                .into(),
                        },
                    };
                }
                "paused" if !pre_launch_paused_goals.allows_auto_activation(tid) => {
                    let reason = if pre_launch_paused_goals.known {
                        "Codex `/goal` was already paused by user before this run"
                    } else {
                        "Codex `/goal` pre-launch snapshot was unavailable; refusing automatic activation of paused goal"
                    };
                    return DetectedCageSession {
                        agent: "codex".into(),
                        session_id: thread_id,
                        session_path: Some(path),
                        state: SessionInterruptState::HumanBlockedOrPaused {
                            reason: reason.into(),
                        },
                    };
                }
                "active" | "usage_limited" | "budget_limited" | "paused" => {
                    if let Some((_, tool)) = pending_human_calls.into_iter().next() {
                        return DetectedCageSession {
                            agent: "codex".into(),
                            session_id: thread_id,
                            session_path: Some(path),
                            state: SessionInterruptState::HumanBlockedOrPaused {
                                reason: format!("Codex is awaiting user response to `{tool}`"),
                            },
                        };
                    }
                    return DetectedCageSession {
                        agent: "codex".into(),
                        session_id: thread_id,
                        session_path: Some(path),
                        state: SessionInterruptState::ActiveGoal {
                            objective: (!objective.trim().is_empty()).then_some(objective),
                            source: "codex:goals_1.sqlite",
                            codex_goal_rev: Some(rev),
                        },
                    };
                }
                _ => {} // "complete" or unknown -> fall through to normal turn state
            }
        }
    }

    let state = if let Some((_, tool)) = pending_human_calls.into_iter().next() {
        SessionInterruptState::HumanBlockedOrPaused {
            reason: format!("Codex is awaiting user response to `{tool}`"),
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => {
                SessionInterruptState::PendingUserPromptPersisted {
                    prompt_preview: (!preview.is_empty()).then_some(preview),
                }
            }
            LastTurnKind::Assistant | LastTurnKind::None => {
                SessionInterruptState::MidTaskInterrupted
            }
        }
    };

    DetectedCageSession {
        agent: "codex".into(),
        session_id: thread_id,
        session_path: Some(path),
        state,
    }
}

fn grok_session_matches_workspace(old_home: &Path, session_dir: &Path, workspace: &Path) -> bool {
    let summary_path = session_dir.join("summary.json");
    if let Ok(Some(raw)) = crate::cage_fs::read_optional_regular_file_under_anchor(
        old_home,
        &summary_path,
        2 * 1024 * 1024,
    ) && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw)
        && let Some(cwd) = v.get("cwd").and_then(|c| c.as_str())
    {
        return workspace_paths_match(cwd, workspace);
    }
    // Fallback to Grok's documented percent-encoded `<cwd>` parent directory name:
    // `$GROK_HOME/sessions/<percent-encoded-cwd>/<session-uuid>/`.
    let Some(ws_seg) = session_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    let decoded = urlencoding::decode(ws_seg)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| ws_seg.to_string());
    if workspace_paths_match(&decoded, workspace) {
        return true;
    }
    let canonical_ws = canonicalize_workspace_virtual_path(workspace);
    let ws_leaf = canonical_ws
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    !ws_leaf.is_empty() && decoded.trim_end_matches('/') == ws_leaf
}

fn grok_updates_contains_prompt_checked(
    old_home: &Path,
    updates_path: &Path,
    expected_prompt: &str,
) -> Result<bool> {
    let needle = expected_prompt.trim();
    if needle.is_empty() {
        return Ok(false);
    }
    let raw_bytes = crate::cage_fs::read_regular_file_under_anchor(
        old_home,
        updates_path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    )
    .with_context(|| {
        format!(
            "read Grok updates.jsonl {} for prompt ownership check",
            updates_path.display()
        )
    })?;
    let text = std::str::from_utf8(&raw_bytes).with_context(|| {
        format!(
            "Grok updates.jsonl {} contains invalid UTF-8 during prompt ownership check",
            updates_path.display()
        )
    })?;
    // Parse strictly as structured JSONL user messages (coalescing consecutive `user_message_chunk`
    // fragments from ACP `session/update`) and require an EXACT trimmed user prompt match — NEVER
    // matching arbitrary substrings inside assistant replies, tool outputs, or sibling metadata!
    // If ANY non-empty JSONL line is truncated or malformed and ownership is NOT established from
    // valid records, return Err (indeterminate evidence) so we NEVER classify as Turn1Unpersisted
    // and blindly replay the command!
    let mut coalesced_user = String::new();
    let mut malformed_lines: usize = 0;
    let flush_check = |buf: &mut String| -> bool {
        let matched = !buf.is_empty() && buf.trim() == needle;
        buf.clear();
        matched
    };
    for line in text.lines() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed_line) else {
            if flush_check(&mut coalesced_user) {
                return Ok(true);
            }
            malformed_lines += 1;
            continue;
        };
        if let Some(upd) = v.pointer("/params/update") {
            let kind = upd
                .get("sessionUpdate")
                .and_then(|k| k.as_str())
                .unwrap_or("");
            if kind == "user_message_chunk" {
                if let Some(content) = upd.get("content") {
                    coalesced_user.push_str(&crate::model::flatten_content(content));
                }
                continue;
            }
            if flush_check(&mut coalesced_user) {
                return Ok(true);
            }
            continue;
        }
        if flush_check(&mut coalesced_user) {
            return Ok(true);
        }
        let is_direct_user = v
            .get("role")
            .and_then(|r| r.as_str())
            .is_some_and(|r| r.eq_ignore_ascii_case("user"))
            || v.get("type")
                .and_then(|t| t.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("user_message"));
        if is_direct_user {
            if let Some(content) = v.get("content") {
                if crate::model::flatten_content(content).trim() == needle {
                    return Ok(true);
                }
            }
        }
    }
    if flush_check(&mut coalesced_user) {
        return Ok(true);
    }
    if malformed_lines > 0 {
        anyhow::bail!(
            "Grok updates.jsonl {} contains {} malformed/truncated JSONL record(s); prompt ownership indeterminate",
            updates_path.display(),
            malformed_lines
        );
    }
    Ok(false)
}

fn inspect_grok_cage(
    old_home: &Path,
    provider_home_override: Option<&Path>,
    workspace: &Path,
    min_mtime: Option<SystemTime>,
    evidence: &GrokLaunchEvidence,
) -> DetectedCageSession {
    // Whenever ANY concurrent sibling Grok launch overlapped OR pre-launch session enumeration
    // was indeterminate without an explicit `--resume <id>`, fail CLOSED immediately (BEFORE
    // candidate enumeration or `Turn1Unpersisted` replay!) so we neither cross-copy a sibling
    // conversation nor blindly replay CLI args over an indeterminate launch!
    if (evidence.sibling_launch_overlapped || evidence.pre_launch_scan_indeterminate)
        && evidence.explicit_resume_id.is_none()
    {
        let reason = if evidence.pre_launch_scan_indeterminate {
            "pre-launch Grok session scan was incomplete/unreadable without explicit --resume; refusing automatic cross-account copy or replay"
        } else {
            "concurrent sibling Grok launch overlapped this cage without explicit --resume; refusing automatic cross-account copy or replay"
        };
        return DetectedCageSession {
            agent: "grok".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::HumanBlockedOrPaused {
                reason: reason.into(),
            },
        };
    }

    let anchor = provider_home_override.unwrap_or(old_home);
    let sessions_dir = match provider_home_override {
        Some(grok_home) => grok_home.join("sessions"),
        None => resolve_grok_sessions_dir(old_home),
    };
    if evidence.explicit_resume_id.is_none() {
        // Also verify current `sessions_dir` tree is readable without partial I/O errors!
        let (_, cur_scan_indeterminate) = snapshot_grok_session_ids_in_sessions_dir(&sessions_dir);
        if cur_scan_indeterminate {
            return DetectedCageSession {
                agent: "grok".into(),
                session_id: None,
                session_path: None,
                state: SessionInterruptState::HumanBlockedOrPaused {
                    reason: "Grok sessions directory scan was incomplete/unreadable during inspection; refusing automatic cross-account copy or replay".into(),
                },
            };
        }
    }

    // Require positive ownership evidence tying any selected Grok session to the interrupted
    // launch:
    // 1) Exact workspace match (`summary.json.cwd` or percent-encoded parent dir),
    // 2) If `--resume <id>` was passed: ONLY that exact `<id>`,
    // 3) Otherwise (new launch): EXCLUDE every pre-existing session present before launch so
    //    an active pre-existing sibling can NEVER be claimed when our launch persisted nothing!
    let mut candidates = match matching_files_checked(&sessions_dir, min_mtime, |p| {
        if p.file_name().and_then(|n| n.to_str()) != Some("updates.jsonl") {
            return false;
        }
        let Some(sdir) = p.parent() else {
            return false;
        };
        let Some(sid) = sdir.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        if let Some(ref explicit_id) = evidence.explicit_resume_id {
            return sid == explicit_id.as_str();
        }
        if evidence.pre_launch_session_ids.contains(sid) {
            return false;
        }
        grok_session_matches_workspace(anchor, sdir, workspace)
    }) {
        Ok(c) => c,
        Err(err) => {
            return DetectedCageSession {
                agent: "grok".into(),
                session_id: None,
                session_path: None,
                state: SessionInterruptState::HumanBlockedOrPaused {
                    reason: format!(
                        "Grok transcript walk encountered an I/O or metadata error ({err}); refusing automatic cross-account copy or replay"
                    ),
                },
            };
        }
    };

    // If CLI prompt text was provided for a new launch, require the candidate's `updates.jsonl`
    // to contain that prompt (rejecting any concurrent sibling's unrelated conversation).
    // Fail CLOSED if any candidate's transcript cannot be read!
    if evidence.explicit_resume_id.is_none() {
        candidates.retain(|p| !is_untouched_synced_host_candidate(old_home, p));
        if let Some(ref prompt) = evidence.expected_prompt {
            let mut matched = Vec::with_capacity(candidates.len());
            for p in candidates {
                match grok_updates_contains_prompt_checked(anchor, &p, prompt) {
                    Ok(true) => matched.push(p),
                    Ok(false) => {}
                    Err(err) => {
                        return DetectedCageSession {
                            agent: "grok".into(),
                            session_id: None,
                            session_path: None,
                            state: SessionInterruptState::HumanBlockedOrPaused {
                                reason: format!(
                                    "Grok prompt ownership check failed to read candidate transcript ({err}); refusing automatic copy or replay"
                                ),
                            },
                        };
                    }
                }
            }
            candidates = matched;
        }
    }

    if candidates.len() > 1 {
        return DetectedCageSession {
            agent: "grok".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "{} concurrent Grok sessions modified in this cage; refusing ambiguous automatic migration (resume manually)",
                    candidates.len()
                ),
            },
        };
    }
    let Some(updates_path) = candidates.into_iter().next() else {
        return DetectedCageSession {
            agent: "grok".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::Turn1Unpersisted,
        };
    };

    let session_dir = updates_path.parent().unwrap_or(old_home);
    let sid = session_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(String::from);

    // 1. Check `plan_mode.json` for pending user plan approval (fail closed on read/parse error!).
    let plan_mode_path = session_dir.join("plan_mode.json");
    match crate::cage_fs::read_optional_regular_file_under_anchor(
        anchor,
        &plan_mode_path,
        4 * 1024 * 1024,
    ) {
        Ok(Some(raw_bytes)) => match serde_json::from_slice::<serde_json::Value>(&raw_bytes) {
            Ok(v) => {
                let awaiting = v
                    .get("awaiting_approval")
                    .or_else(|| v.get("pending_approval"))
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false)
                    || v.get("status")
                        .or_else(|| v.get("state"))
                        .and_then(|x| x.as_str())
                        .is_some_and(|s| {
                            let l = s.to_ascii_lowercase();
                            l.contains("awaiting") || l.contains("pending_approval")
                        });
                if awaiting {
                    return DetectedCageSession {
                        agent: "grok".into(),
                        session_id: sid,
                        session_path: Some(updates_path),
                        state: SessionInterruptState::HumanBlockedOrPaused {
                            reason: "Grok plan mode is awaiting explicit user approval".into(),
                        },
                    };
                }
            }
            Err(err) => {
                return DetectedCageSession {
                    agent: "grok".into(),
                    session_id: sid,
                    session_path: Some(updates_path),
                    state: SessionInterruptState::HumanBlockedOrPaused {
                        reason: format!(
                            "Grok plan_mode.json is malformed/truncated ({err}); approval state indeterminate, withholding auto-continue"
                        ),
                    },
                };
            }
        },
        Ok(None) => {}
        Err(err) => {
            return DetectedCageSession {
                agent: "grok".into(),
                session_id: sid,
                session_path: Some(updates_path),
                state: SessionInterruptState::HumanBlockedOrPaused {
                    reason: format!(
                        "Grok plan_mode.json could not be read ({err}); approval state indeterminate, withholding auto-continue"
                    ),
                },
            };
        }
    }

    // 2. Check `goal/state.json` (native Grok `/goal` state machine; fail closed on read/parse error!).
    //    Do NOT return `ActiveGoal` early — we MUST still validate `updates.jsonl` (UTF-8, JSONL
    //    integrity, and pending human-blocking tools) BEFORE selecting any automatic action!
    let mut active_goal_objective: Option<Option<String>> = None;
    let goal_state_path = session_dir.join("goal").join("state.json");
    match crate::cage_fs::read_optional_regular_file_under_anchor(
        anchor,
        &goal_state_path,
        4 * 1024 * 1024,
    ) {
        Ok(Some(raw_bytes)) => match serde_json::from_slice::<serde_json::Value>(&raw_bytes) {
            Ok(v) => {
                let st = v
                    .get("status")
                    .or_else(|| v.get("state"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let obj = v
                    .get("objective")
                    .and_then(|x| x.as_str())
                    .map(String::from);
                match st.as_str() {
                    "user_paused" | "blocked" | "budget_limited" => {
                        return DetectedCageSession {
                            agent: "grok".into(),
                            session_id: sid,
                            session_path: Some(updates_path),
                            state: SessionInterruptState::HumanBlockedOrPaused {
                                reason: format!("Grok `/goal` status is `{st}`"),
                            },
                        };
                    }
                    "active" | "executing" | "interrupted" | "infra_paused" | "back_off_paused"
                    | "no_progress_paused" | "paused" => {
                        active_goal_objective = Some(obj);
                    }
                    _ => {}
                }
            }
            Err(err) => {
                return DetectedCageSession {
                    agent: "grok".into(),
                    session_id: sid,
                    session_path: Some(updates_path),
                    state: SessionInterruptState::HumanBlockedOrPaused {
                        reason: format!(
                            "Grok goal/state.json is malformed/truncated ({err}); goal state indeterminate, withholding auto-continue"
                        ),
                    },
                };
            }
        },
        Ok(None) => {}
        Err(err) => {
            return DetectedCageSession {
                agent: "grok".into(),
                session_id: sid,
                session_path: Some(updates_path),
                state: SessionInterruptState::HumanBlockedOrPaused {
                    reason: format!(
                        "Grok goal/state.json could not be read ({err}); goal state indeterminate, withholding auto-continue"
                    ),
                },
            };
        }
    }

    // 3. Inspect `updates.jsonl` ACP stream — fail CLOSED on ANY read, UTF-8, or JSONL parse
    //    error so an unreadable/truncated approval or tool state NEVER becomes `ActiveGoal` or
    //    `MidTaskInterrupted`!
    let mut last_turn = LastTurnKind::None;
    let mut last_tool_name: Option<String> = None;
    let mut pending_human_tools: HashMap<String, String> = HashMap::new();
    let raw_bytes = match crate::cage_fs::read_regular_file_under_anchor(
        anchor,
        &updates_path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    ) {
        Ok(b) => b,
        Err(err) => {
            return DetectedCageSession {
                agent: "grok".into(),
                session_id: sid,
                session_path: Some(updates_path),
                state: SessionInterruptState::HumanBlockedOrPaused {
                    reason: format!(
                        "Grok updates.jsonl could not be read for state inspection ({err}); withholding auto-continue"
                    ),
                },
            };
        }
    };
    let raw = match std::str::from_utf8(&raw_bytes) {
        Ok(s) => s,
        Err(err) => {
            return DetectedCageSession {
                agent: "grok".into(),
                session_id: sid,
                session_path: Some(updates_path),
                state: SessionInterruptState::HumanBlockedOrPaused {
                    reason: format!(
                        "Grok updates.jsonl contains invalid UTF-8 ({err}); withholding auto-continue"
                    ),
                },
            };
        }
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v = match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(v) => v,
            Err(err) => {
                return DetectedCageSession {
                    agent: "grok".into(),
                    session_id: sid,
                    session_path: Some(updates_path),
                    state: SessionInterruptState::HumanBlockedOrPaused {
                        reason: format!(
                            "Grok updates.jsonl contains malformed/truncated JSONL record ({err}); approval/tool state indeterminate, withholding auto-continue"
                        ),
                    },
                };
            }
        };
        let Some(upd) = v.pointer("/params/update").and_then(|x| x.as_object()) else {
            continue;
        };
        let kind = upd
            .get("sessionUpdate")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        match kind {
            "user_message_chunk" => {
                let txt = upd
                    .get("content")
                    .and_then(|c| c.get("text"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                last_turn = LastTurnKind::UserPrompt(clip_chars(txt.trim(), 120));
            }
            "agent_message_chunk" => {
                last_turn = LastTurnKind::Assistant;
            }
            "tool_call" => {
                let id = upd
                    .get("toolCallId")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let title = upd
                    .get("title")
                    .or_else(|| upd.get("name"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if !title.is_empty() {
                    last_tool_name = Some(title.clone());
                }
                if is_human_blocking_tool(&title) && !id.is_empty() {
                    pending_human_tools.insert(id, title);
                }
            }
            "tool_call_update" => {
                let status = upd
                    .get("status")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                // Clear pending human-blocking tools ONLY on affirmative terminal evidence;
                // intermediate progress updates (`in_progress`, `pending`, `running`, or empty)
                // MUST preserve `pending_human_tools` so `/goal resume` never fires while a
                // human question or approval is still outstanding!
                if matches!(
                    status.as_str(),
                    "completed" | "failed" | "cancelled" | "canceled"
                ) {
                    if let Some(id) = upd.get("toolCallId").and_then(|x| x.as_str()) {
                        pending_human_tools.remove(id);
                    }
                    if matches!(status.as_str(), "completed" | "failed") {
                        last_turn = LastTurnKind::ToolResult;
                    }
                }
            }
            _ => {}
        }
    }

    let state = if let Some((_, tool)) = pending_human_tools.into_iter().next() {
        SessionInterruptState::HumanBlockedOrPaused {
            reason: format!("Grok is awaiting user input for `{tool}`"),
        }
    } else if let Some(obj) = active_goal_objective {
        SessionInterruptState::ActiveGoal {
            objective: obj,
            source: "grok:goal/state.json",
            codex_goal_rev: None,
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => {
                SessionInterruptState::PendingUserPromptPersisted {
                    prompt_preview: (!preview.is_empty()).then_some(preview),
                }
            }
            LastTurnKind::Assistant | LastTurnKind::None => {
                SessionInterruptState::MidTaskInterrupted
            }
        }
    };

    DetectedCageSession {
        agent: "grok".into(),
        session_id: sid,
        session_path: Some(updates_path),
        state,
    }
}

fn inspect_agy_cage(old_home: &Path, min_mtime: Option<SystemTime>) -> DetectedCageSession {
    // Both `GEMINI_CLI_HOME=<cage_home>` (appending `.gemini`) and `GEMINI_HOME=<cage_home>/.gemini`
    // resolve to `<cage_home>/.gemini/antigravity-cli`.
    let agy_root = resolve_gemini_dir(old_home).join("antigravity-cli");
    let conv_dir = agy_root.join("conversations");
    let brain_dir = agy_root.join("brain");

    let mut db_cands = matching_files(&conv_dir, min_mtime, |p| {
        p.extension().and_then(|e| e.to_str()) == Some("db")
    });
    let mut transcript_cands = matching_files(&brain_dir, min_mtime, |p| {
        p.file_name().and_then(|n| n.to_str()) == Some("transcript.jsonl")
    });
    db_cands.retain(|p| !is_untouched_synced_host_candidate(old_home, p));
    transcript_cands.retain(|p| !is_untouched_synced_host_candidate(old_home, p));
    let mut distinct_ids = BTreeSet::new();
    for db in &db_cands {
        if let Some(id) = db.file_stem().and_then(|s| s.to_str()) {
            distinct_ids.insert(id.to_string());
        }
    }
    for tr in &transcript_cands {
        if let Some(id) = tr
            .strip_prefix(&brain_dir)
            .ok()
            .and_then(|r| r.components().next())
            .and_then(|c| c.as_os_str().to_str())
        {
            distinct_ids.insert(id.to_string());
        }
    }
    if distinct_ids.len() > 1 {
        return DetectedCageSession {
            agent: "agy".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::HumanBlockedOrPaused {
                reason: format!(
                    "{} concurrent Antigravity sessions modified in this workspace cage; refusing ambiguous automatic migration (resume manually)",
                    distinct_ids.len()
                ),
            },
        };
    }
    let db_cand = db_cands.into_iter().next();
    let transcript_cand = transcript_cands.into_iter().next();

    let (sid, primary_path, transcript_path) = match (&db_cand, &transcript_cand) {
        (Some(db), _) => {
            let id = db.file_stem().and_then(|s| s.to_str()).map(String::from);
            let tr = id
                .as_deref()
                .map(|u| {
                    brain_dir
                        .join(u)
                        .join(".system_generated")
                        .join("logs")
                        .join("transcript.jsonl")
                })
                .filter(|p| p.is_file());
            (id, Some(db.clone()), tr)
        }
        (None, Some(tr)) => {
            // `brain/<uuid>/.system_generated/logs/transcript.jsonl`
            let id = tr
                .strip_prefix(&brain_dir)
                .ok()
                .and_then(|r| r.components().next())
                .and_then(|c| c.as_os_str().to_str())
                .map(String::from);
            (id, Some(tr.clone()), Some(tr.clone()))
        }
        (None, None) => {
            return DetectedCageSession {
                agent: "agy".into(),
                session_id: None,
                session_path: None,
                state: SessionInterruptState::Turn1Unpersisted,
            };
        }
    };

    let mut active_goal: Option<String> = None;
    let mut pending_human_reason: Option<String> = None;
    let mut last_tool_name: Option<String> = None;
    let mut last_turn = LastTurnKind::None;

    if let Some(tr_path) = transcript_path.as_deref()
        && let Ok(raw_bytes) = crate::cage_fs::read_regular_file_under_anchor(
            old_home,
            tr_path,
            crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
        )
    {
        let raw = String::from_utf8_lossy(&raw_bytes);
        for line in raw.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let source = v.get("source").and_then(|x| x.as_str()).unwrap_or("");
            let step_type = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
            let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
            let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");

            if source == "USER_EXPLICIT" {
                pending_human_reason = None;
                let trimmed = unwrap_user_request_tags(content);
                if let Some(rest) = trimmed.strip_prefix("/goal") {
                    let arg = rest.trim();
                    if arg.eq_ignore_ascii_case("clear") || arg.eq_ignore_ascii_case("stop") {
                        active_goal = None;
                    } else if !arg.is_empty() {
                        active_goal = Some(arg.to_string());
                    }
                }
                last_turn = LastTurnKind::UserPrompt(clip_chars(trimmed, 120));
            } else if source == "MODEL" {
                let mut saw_tool = false;
                if let Some(calls) = v.get("tool_calls").and_then(|x| x.as_array())
                    && !calls.is_empty()
                {
                    saw_tool = true;
                    for tc in calls {
                        let name = tc.get("name").and_then(|x| x.as_str()).unwrap_or("");
                        if !name.is_empty() {
                            last_tool_name = Some(name.to_string());
                        }
                        if is_human_blocking_tool(name) {
                            pending_human_reason = Some(format!(
                                "Antigravity is waiting on user response to `{name}`"
                            ));
                        }
                    }
                }
                if !saw_tool {
                    last_turn = LastTurnKind::Assistant;
                }
            } else if step_type.to_ascii_lowercase().contains("tool")
                || status.eq_ignore_ascii_case("DONE") && !source.eq_ignore_ascii_case("SYSTEM")
            {
                if pending_human_reason.is_some()
                    && step_type.to_ascii_lowercase().contains("tool_result")
                {
                    pending_human_reason = None;
                }
                last_turn = LastTurnKind::ToolResult;
            }
        }
    }

    let state = if let Some(reason) = pending_human_reason {
        SessionInterruptState::HumanBlockedOrPaused { reason }
    } else if let Some(obj) = active_goal {
        SessionInterruptState::ActiveGoal {
            objective: Some(obj),
            source: "agy:transcript.jsonl",
            codex_goal_rev: None,
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => {
                SessionInterruptState::PendingUserPromptPersisted {
                    prompt_preview: (!preview.is_empty()).then_some(preview),
                }
            }
            LastTurnKind::Assistant | LastTurnKind::None => {
                SessionInterruptState::MidTaskInterrupted
            }
        }
    };

    DetectedCageSession {
        agent: "agy".into(),
        session_id: sid,
        session_path: primary_path,
        state,
    }
}

// ---------------------------------------------------------------------------
// Per-Agent Rebind CLI Argument Construction
// ---------------------------------------------------------------------------

fn build_claude_rebind_argv(
    original_args: &[String],
    sid: &str,
    prompt: Option<&str>,
) -> Vec<String> {
    let value_flags = [
        "--add-dir",
        "--agent",
        "--agents",
        "--allowedTools",
        "--allowed-tools",
        "--append-system-prompt",
        "--append-system-prompt-file",
        "--autocompact",
        "--betas",
        "--debug-file",
        "--disallowedTools",
        "--disallowed-tools",
        "--effort",
        "--environment",
        "--fallback-model",
        "--input-format",
        "--json-schema",
        "--max-budget-usd",
        "--max-turns",
        "--mcp-config",
        "--model",
        "-n",
        "--name",
        "--output-format",
        "--permission-mode",
        "--permission-prompts",
        "--plugin-dir",
        "--session-id",
        "--settings",
        "--system-prompt",
        "--system-prompt-file",
        "--system-prompt-snapshot",
        "--tools",
    ];
    let drop_with_opt_val = ["-r", "--resume"];
    let drop_bool = ["-c", "--continue"];

    let mut out = strip_prompt_and_resume_flags(
        original_args,
        &value_flags,
        &drop_with_opt_val,
        &drop_bool,
        &[],
    );
    out.push("--resume".to_string());
    out.push(sid.to_string());
    if let Some(p) = prompt {
        // Guard with `--` so variadic flags like `--allowedTools Bash` never eat the prompt.
        out.push("--".to_string());
        out.push(p.to_string());
    }
    out
}

fn build_codex_rebind_argv(
    original_args: &[String],
    sid: &str,
    prompt: Option<&str>,
) -> Vec<String> {
    let is_exec = matches!(
        original_args.first().map(String::as_str),
        Some("exec" | "e")
    );
    let value_flags = [
        "-c",
        "--config",
        "--enable",
        "--disable",
        "-i",
        "--image",
        "-m",
        "--model",
        "-p",
        "--profile",
        "-s",
        "--sandbox",
        "-a",
        "--ask-for-approval",
        "-C",
        "--cd",
        "--add-dir",
        "-o",
        "--output-last-message",
        "--output-schema",
        "--color",
        "--remote",
        "--remote-auth-token-env",
    ];

    if is_exec {
        let mut tail = &original_args[1..];
        if tail.first().map(String::as_str) == Some("resume") {
            tail = &tail[1..];
        }
        let preserved = strip_prompt_and_resume_flags(tail, &value_flags, &[], &["--last"], &[]);
        let mut out = vec!["exec".to_string(), "resume".to_string()];
        out.extend(preserved);
        out.push(sid.to_string());
        if let Some(p) = prompt {
            out.push(p.to_string());
        }
        return out;
    }

    let mut slice = original_args;
    if slice.first().map(String::as_str) == Some("resume") {
        slice = &slice[1..];
    }
    let preserved = strip_prompt_and_resume_flags(slice, &value_flags, &[], &["--last"], &[]);
    let mut out = vec!["resume".to_string()];
    out.extend(preserved);
    out.push(sid.to_string());
    if let Some(p) = prompt {
        out.push(p.to_string());
    }
    out
}

fn build_grok_rebind_argv(
    original_args: &[String],
    sid: &str,
    prompt: Option<&str>,
) -> Vec<String> {
    let is_single = original_args
        .iter()
        .any(|a| a == "-p" || a == "--single" || a.starts_with("--single="));
    let value_flags = [
        "--add-dir",
        "--agent",
        "--agents",
        "--allow",
        "--allowedTools",
        "--allowed-tools",
        "--cwd",
        "--debug-file",
        "--deny",
        "--disallowedTools",
        "--disallowed-tools",
        "--json-schema",
        "--leader-socket",
        "-m",
        "--model",
        "--max-turns",
        "--output-format",
        "--permission-mode",
        "--prompt-file",
        "--prompt-json",
        "--reasoning-effort",
        "--effort",
        "--rules",
        "-s",
        "--session-id",
        "--sandbox",
        "--system-prompt",
        "--system-prompt-file",
        "--system-prompt-override",
        "--tools",
    ];
    let drop_with_opt_val = ["-r", "--resume", "-p", "--single"];
    let drop_bool = ["-c", "--continue"];

    let mut out = strip_prompt_and_resume_flags(
        original_args,
        &value_flags,
        &drop_with_opt_val,
        &drop_bool,
        &[],
    );
    out.push("--resume".to_string());
    out.push(sid.to_string());
    if let Some(p) = prompt {
        if is_single {
            out.push("-p".to_string());
        }
        out.push(p.to_string());
    }
    out
}

fn build_agy_rebind_argv(original_args: &[String], sid: &str, prompt: Option<&str>) -> Vec<String> {
    let is_print = original_args.iter().any(|a| {
        matches!(a.as_str(), "-p" | "--print" | "--prompt")
            || a.starts_with("--print=")
            || a.starts_with("--prompt=")
            || a.starts_with("-p=")
    });
    let value_flags = [
        "--add-dir",
        "--agent",
        "--effort",
        "--input-format",
        "--json-schema",
        "--log-file",
        "--mode",
        "--model",
        "--output-format",
        "--print-timeout",
        "--project",
        "--settings",
    ];
    let drop_with_val = [
        "-r",
        "--resume",
        "--conversation",
        "-p",
        "--print",
        "--prompt",
        "-i",
        "--prompt-interactive",
    ];
    let drop_bool = ["-c", "--continue"];

    let mut out =
        strip_prompt_and_resume_flags(original_args, &value_flags, &drop_with_val, &drop_bool, &[]);
    out.push("--resume".to_string());
    out.push(sid.to_string());
    if let Some(p) = prompt {
        if is_print {
            out.push("-p".to_string());
        } else {
            // `-i` / `--prompt-interactive` runs an initial prompt interactively and keeps the session open.
            out.push("-i".to_string());
        }
        out.push(p.to_string());
    }
    out
}

fn strip_prompt_and_resume_flags(
    args: &[String],
    keep_value_flags: &[&str],
    drop_value_flags: &[&str],
    drop_bool_flags: &[&str],
    _reserved: &[&str],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            // Everything after `--` is the old positional prompt; drop it.
            break;
        }
        if drop_bool_flags.contains(&a.as_str()) {
            i += 1;
            continue;
        }
        // Drop `--flag=val` variants
        if drop_value_flags
            .iter()
            .any(|f| a.starts_with(&format!("{f}=")))
        {
            i += 1;
            continue;
        }
        if drop_value_flags.contains(&a.as_str()) {
            i += 1;
            if i < args.len() && !args[i].starts_with('-') {
                i += 1;
            }
            continue;
        }
        if keep_value_flags.contains(&a.as_str()) {
            out.push(a.clone());
            i += 1;
            if i < args.len() {
                out.push(args[i].clone());
                i += 1;
            }
            continue;
        }
        if a.starts_with('-') {
            out.push(a.clone());
            i += 1;
            continue;
        }
        // Positional argument (old session ID or old prompt): drop it.
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Codex goals_1.sqlite Single-Thread Migration & Anchored Cage File Helpers
// ---------------------------------------------------------------------------

const MAX_CAGE_SQLITE_BYTES: u64 = 64 * 1024 * 1024;

fn codex_home_anchor_and_rel(codex_home: &Path) -> (&Path, &'static [&'static str]) {
    if codex_home.file_name() == Some(std::ffi::OsStr::new(".codex")) {
        if let Some(parent) = codex_home.parent() {
            return (parent, &[".codex"]);
        }
    }
    (codex_home, &[])
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileSnapStamp {
    ino: u64,
    size: i64,
    mtime: i64,
    mtime_nsec: i64,
}

#[cfg(unix)]
fn stat_regular_stamp_under_dir_fd(
    dir_fd: &rustix::fd::OwnedFd,
    filename: &str,
) -> Result<Option<FileSnapStamp>> {
    use rustix::fs::{AtFlags, statat};
    match statat(dir_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
                anyhow::bail!("refusing non-regular Codex goals file `{filename}`");
            }
            Ok(Some(FileSnapStamp {
                ino: st.st_ino as u64,
                size: st.st_size,
                mtime: st.st_mtime as i64,
                mtime_nsec: st.st_mtime_nsec as i64,
            }))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => anyhow::bail!("statat `{filename}`: {e}"),
    }
}

#[cfg(unix)]
fn read_optional_regular_bytes_under_dir_fd(
    dir_fd: impl rustix::fd::AsFd,
    filename: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags, fstat, openat};
    use std::io::Read as _;
    let fd = match openat(
        dir_fd,
        filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => anyhow::bail!("openat `{filename}` with O_NOFOLLOW|O_NONBLOCK: {e}"),
    };
    let st = fstat(&fd).map_err(|e| anyhow::anyhow!("fstat `{filename}`: {e}"))?;
    if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
        anyhow::bail!("refusing non-regular Codex goals file `{filename}`");
    }
    if st.st_size < 0 || (st.st_size as u64) > max_bytes {
        anyhow::bail!("Codex goals file `{filename}` exceeds {max_bytes} bytes");
    }
    let file = fs::File::from(fd);
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        anyhow::bail!("Codex goals file `{filename}` exceeded {max_bytes} bytes during read");
    }
    Ok(Some(buf))
}

/// Stages a transactionally consistent snapshot of `goals_1.sqlite` (+ optional `goals_1.sqlite-wal`)
/// out of a writable cage strictly through ONE kernel-pinned `dir_fd` into a private `0700`/`0600`
/// host `TempDir` BEFORE calling `rusqlite::Connection::open`.
///
/// Re-verifies `(inode, size, mtime, mtime_nsec)` of BOTH `goals_1.sqlite` and `goals_1.sqlite-wal`
/// PLUS SQLite's file change counter (bytes `24..28`) and WAL header salt (bytes `0..32`) before
/// and after copying (retrying up to 5 times if a live checkpoint ran mid-copy) AND checks
/// `PRAGMA quick_check(1)` so a mid-checkpoint split snapshot can NEVER omit a committed goal!
/// Copies `goals_1.sqlite` (+ optional `-wal` AND rollback `-journal`) through ONE kernel-pinned
/// `dir_fd` into a private `0700`/`0600` host `TempDir`, then opens SQLite on that private copy.
///
/// Re-verifies `(inode, size, mtime, mtime_nsec)` of ALL THREE files (`goals_1.sqlite`, `-wal`,
/// and `-journal`) plus exact byte stability of `-wal` and `-journal` across the copy (retrying up
/// to 5 times if a live writer/checkpoint ran mid-copy), lets SQLite automatically roll back any
/// hot rollback journal strictly inside the private temp dir via `PRAGMA quick_check(1)`, and then
/// sets `PRAGMA query_only = ON;` so neither uncommitted DELETE-mode pages nor mid-checkpoint WAL
/// splits can ever corrupt or omit a committed goal!
///
/// Distinguishes genuine `ENOENT` (`Ok(None)`) from symlink, permission, or I/O errors (`Err`).
fn stage_codex_sqlite_readonly(
    codex_home: &Path,
) -> Result<Option<(tempfile::TempDir, Connection)>> {
    let (anchor, rel) = codex_home_anchor_and_rel(codex_home);

    #[cfg(not(unix))]
    {
        let _ = (anchor, rel);
        anyhow::bail!(
            "refusing unpinned non-Unix Codex goals snapshot under {}",
            codex_home.display()
        )
    }

    #[cfg(unix)]
    {
        let Some(dir_fd) = crate::cage_fs::open_dir_fd_pinned_optional(anchor, rel)? else {
            return Ok(None);
        };
        if stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite")?.is_none() {
            return Ok(None);
        }

        const MAX_SNAP_ATTEMPTS: usize = 5;
        let mut last_reason = String::new();
        for attempt in 0..MAX_SNAP_ATTEMPTS {
            let db_stamp_before = stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
            let Some(db_before) = db_stamp_before else {
                return Ok(None);
            };
            let wal_stamp_before = stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite-wal")?;
            let journal_stamp_before =
                stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite-journal")?;

            // Read sidecars -> main DB -> sidecars and re-stat ALL THREE to detect any concurrent
            // WAL checkpoint or DELETE-mode commit/rollback!
            let wal_bytes_1 = read_optional_regular_bytes_under_dir_fd(
                &dir_fd,
                "goals_1.sqlite-wal",
                MAX_CAGE_SQLITE_BYTES,
            )?;
            let journal_bytes_1 = read_optional_regular_bytes_under_dir_fd(
                &dir_fd,
                "goals_1.sqlite-journal",
                MAX_CAGE_SQLITE_BYTES,
            )?;
            let Some(db_bytes) = read_optional_regular_bytes_under_dir_fd(
                &dir_fd,
                "goals_1.sqlite",
                MAX_CAGE_SQLITE_BYTES,
            )?
            else {
                return Ok(None);
            };
            let wal_bytes_2 = read_optional_regular_bytes_under_dir_fd(
                &dir_fd,
                "goals_1.sqlite-wal",
                MAX_CAGE_SQLITE_BYTES,
            )?;
            let journal_bytes_2 = read_optional_regular_bytes_under_dir_fd(
                &dir_fd,
                "goals_1.sqlite-journal",
                MAX_CAGE_SQLITE_BYTES,
            )?;
            let db_stamp_after = stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
            let wal_stamp_after = stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite-wal")?;
            let journal_stamp_after =
                stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite-journal")?;

            let stamps_stable = db_stamp_after == Some(db_before)
                && wal_stamp_after == wal_stamp_before
                && journal_stamp_after == journal_stamp_before;
            let wal_stable = wal_bytes_1 == wal_bytes_2;
            let journal_stable = journal_bytes_1 == journal_bytes_2;
            if !stamps_stable || !wal_stable || !journal_stable {
                last_reason = format!(
                    "concurrent SQLite checkpoint/journal write detected on attempt {}",
                    attempt + 1
                );
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }

            let tmp = crate::cage_fs::create_private_tempdir("berth-codex-goals-")?;
            let staged_db = tmp.path().join("goals_1.sqlite");
            crate::cage_fs::write_private_file_0600(&staged_db, &db_bytes)?;
            if let Some(ref wb) = wal_bytes_2 {
                crate::cage_fs::write_private_file_0600(
                    &tmp.path().join("goals_1.sqlite-wal"),
                    wb,
                )?;
            }
            if let Some(ref jb) = journal_bytes_2 {
                // Reject any cage-supplied rollback journal carrying SQLite's super-journal
                // trailer (`aJournalMagic` at EOF) BEFORE writing or opening SQLite, preventing
                // bundled SQLite's `readSuperJournal`/`pager_delsuper` from ever accessing or
                // deleting external host paths outside our private staging directory!
                validate_rollback_journal_no_super_journal(jb)?;
                crate::cage_fs::write_private_file_0600(
                    &tmp.path().join("goals_1.sqlite-journal"),
                    jb,
                )?;
            }
            let conn = Connection::open(&staged_db)?;
            let _ = conn.execute_batch("PRAGMA trusted_schema = OFF;");
            // Run `PRAGMA quick_check(1)` BEFORE enabling `query_only = ON` so SQLite cleanly
            // rolls back any hot `goals_1.sqlite-journal` strictly inside our private TempDir
            // (exposing ONLY committed rows, never uncommitted DELETE-mode pages!).
            match conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0)) {
                Ok(res) if res.eq_ignore_ascii_case("ok") => {
                    let _ = conn.execute_batch("PRAGMA query_only = ON;");
                    return Ok(Some((tmp, conn)));
                }
                Ok(other) => {
                    last_reason = format!("staged goals_1.sqlite quick_check failed: {other}");
                }
                Err(e) => {
                    last_reason = format!("staged goals_1.sqlite unreadable: {e}");
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        anyhow::bail!(
            "failed to capture consistent snapshot of {}: {last_reason}",
            codex_home.join("goals_1.sqlite").display()
        )
    }
}

/// Exact 8-byte `aJournalMagic` checked by SQLite's `readSuperJournal` at EOF (`szJ - 8`).
const SQLITE_JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

fn validate_rollback_journal_no_super_journal(bytes: &[u8]) -> Result<()> {
    if bytes.len() >= 16 && bytes[bytes.len() - 8..] == SQLITE_JOURNAL_MAGIC {
        anyhow::bail!(
            "refusing Codex goals_1.sqlite-journal with SQLite super-journal trailer (external host path access prohibited)"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn validate_destination_rollback_journal_under_dir_fd(dir_fd: impl rustix::fd::AsFd) -> Result<()> {
    if let Some(jb) = read_optional_regular_bytes_under_dir_fd(
        dir_fd,
        "goals_1.sqlite-journal",
        MAX_CAGE_SQLITE_BYTES,
    )? {
        validate_rollback_journal_no_super_journal(&jb)?;
    }
    Ok(())
}

struct CodexGoalSnapshot {
    goal_id: String,
    status: String,
    objective: String,
    updated_at_ms: i64,
}

fn read_codex_goal_row(codex_home: &Path, thread_id: &str) -> Result<Option<CodexGoalSnapshot>> {
    let Some((_tmp, conn)) = stage_codex_sqlite_readonly(codex_home)? else {
        return Ok(None);
    };
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'thread_goals')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .context("inspect source goals_1.sqlite schema")?
        != 0;
    if !has_table {
        return Ok(None);
    }
    match conn.query_row(
        "SELECT goal_id, status, objective, updated_at_ms FROM thread_goals WHERE thread_id = ?1",
        [thread_id],
        |row| {
            Ok(CodexGoalSnapshot {
                goal_id: row.get::<_, String>(0)?,
                status: row.get::<_, String>(1)?,
                objective: row.get::<_, String>(2)?,
                updated_at_ms: row.get::<_, i64>(3)?,
            })
        },
    ) {
        Ok(snap) => Ok(Some(snap)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(anyhow::anyhow!(
            "query Codex goal row for thread `{thread_id}` failed: {e}"
        )),
    }
}

fn extract_update_goal_status(args: Option<&serde_json::Value>) -> Option<String> {
    let v = args?;
    if let Some(obj) = v.as_object() {
        return obj.get("status").and_then(|s| s.as_str()).map(String::from);
    }
    if let Some(raw) = v.as_str()
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw)
    {
        return parsed
            .get("status")
            .and_then(|s| s.as_str())
            .map(String::from);
    }
    None
}

/// Host-owned cross-process exclusive lock coordinating concurrent Codex `goals_1.sqlite`
/// migrations into the same shared destination cage home. Stored inside protected per-user
/// `0700` runtime state (outside any shared `/tmp` root and outside any writable cage home)
/// so neither sandboxed agents nor other local Unix users can interfere or collide!
struct GoalsMigrationLock {
    _file: fs::File,
}

impl GoalsMigrationLock {
    fn acquire(codex_home: &Path) -> Result<Self> {
        let lock_dir = crate::berth::BerthPaths::from_env()
            .state_dir
            .join("locks")
            .join("goals");
        crate::cage_fs::create_private_dir_all_0700(&lock_dir)?;
        let canon = fs::canonicalize(codex_home).unwrap_or_else(|_| codex_home.to_path_buf());
        let key = crate::bundle::sha256_hex(canon.to_string_lossy().as_bytes());
        let lock_path = lock_dir.join(format!("{}.lock", &key[..32]));
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("open goals migration lock {}", lock_path.display()))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        anyhow::bail!(
                            "timed out acquiring goals migration lock {}",
                            lock_path.display()
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(e)
                        .with_context(|| format!("lock goals migration {}", lock_path.display()));
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExpectedCodexGoalFullRow {
    pub goal_id: String,
    pub objective: String,
    pub status: String,
    pub token_budget: Option<i64>,
    pub tokens_used: i64,
    pub time_used: i64,
    pub created_ms: i64,
    pub updated_ms: i64,
}

impl ExpectedCodexGoalFullRow {
    fn from_payload(p: &PinnedCodexGoalMergePayload, status: &str) -> Self {
        Self {
            goal_id: p.goal_id.clone(),
            objective: p.objective.clone(),
            status: status.to_string(),
            token_budget: p.token_budget,
            tokens_used: p.tokens_used,
            time_used: p.time_used,
            created_ms: p.created_ms,
            updated_ms: p.updated_ms,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PinnedCodexGoalMergePayload {
    pub thread_id: String,
    pub goal_id: String,
    pub objective: String,
    pub target_status: String,
    pub token_budget: Option<i64>,
    pub tokens_used: i64,
    pub time_used: i64,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub activate: bool,
    /// Optional inspected `(goal_id, status, updated_at_ms)` revision bound atomically inside
    /// `BEGIN IMMEDIATE` so a pause/completion/replacement committed after source snapshotting
    /// (on the same cage OR an existing destination row) can NEVER be overwritten!
    #[serde(default)]
    pub expected_goal_id: Option<String>,
    #[serde(default)]
    pub expected_status: Option<String>,
    #[serde(default)]
    pub expected_updated_at_ms: Option<i64>,
    /// Optional full 8-column expected row used by staged/post-commit repairs so even an
    /// objective/budget/counter edit that kept the same revision tuple is preserved!
    #[serde(default)]
    pub expected_full_row: Option<ExpectedCodexGoalFullRow>,
    /// When `true` (same-cage rebind where the goal existed at inspection time), a missing row
    /// inside `BEGIN IMMEDIATE` MUST NOT be re-inserted as active — it indicates the user or
    /// agent cleared the goal after snapshotting, so auto-continue is withheld cleanly.
    #[serde(default)]
    pub require_existing_row: bool,
    /// When `true` (fresh publication lost `EEXIST` to a concurrent writer), ANY existing row
    /// for `thread_id` in destination belongs to the winning writer and MUST be preserved!
    #[serde(default)]
    pub preserve_any_existing_row: bool,
    /// Host-only cage lock directories (`<acct>` and `<acct>/ws-<id>`) that the child merge
    /// helper itself MUST exclusively `flock` BEFORE validating/opening SQLite on macOS,
    /// holding exclusion across the entire SQLite connection lifetime even if parent dies!
    #[serde(default)]
    pub macos_lock_dirs: Vec<PathBuf>,
    /// When set during cross-cage activation, the pinned merge helper opens the pinned source
    /// `goals_1.sqlite` under `BEGIN IMMEDIATE` (blocking ALL concurrent source SQLite writers),
    /// verifies the source row STILL matches `(goal_id, status, updated_at_ms)` verbatim, and
    /// holds `BEGIN IMMEDIATE` across destination `COMMIT` so NO concurrent source pause/clear/
    /// replacement + parent termination can EVER leave a superseded goal durably active!
    #[serde(default)]
    pub verify_source_goal_id: Option<String>,
    #[serde(default)]
    pub verify_source_status: Option<String>,
    #[serde(default)]
    pub verify_source_updated_at_ms: Option<i64>,
    /// Optional path where the helper writes `PinnedCodexGoalMergeOutput` JSON instead of stdout.
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    /// Optional source `.codex` directory verified after acquiring `macos_lock_dirs`
    /// exclusively across both source and destination cages.
    #[serde(default)]
    pub macos_source_codex_dir: Option<PathBuf>,
}

const PINNED_MERGE_DELETE_SENTINEL: &str = "__berth_delete_if_matching__";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PinnedCodexGoalMergeOutput {
    #[serde(default)]
    withheld_reason: Option<String>,
}

fn upsert_goal_row_on_conn(
    dst: &Connection,
    p: &PinnedCodexGoalMergePayload,
) -> Result<Option<String>> {
    dst.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE IF NOT EXISTS thread_goals (
            thread_id TEXT PRIMARY KEY NOT NULL,
            goal_id TEXT NOT NULL,
            objective TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','paused','blocked','usage_limited','budget_limited','complete')),
            token_budget INTEGER,
            tokens_used INTEGER NOT NULL DEFAULT 0,
            time_used_seconds INTEGER NOT NULL DEFAULT 0,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS thread_goal_continuation_deferrals (
            thread_id TEXT PRIMARY KEY NOT NULL REFERENCES thread_goals(thread_id) ON DELETE CASCADE
        );",
    )?;
    dst.execute_batch("BEGIN IMMEDIATE;")?;
    let mut withheld_reason: Option<String> = None;
    let res = (|| -> Result<()> {
        let existing_dst = match dst.query_row(
            "SELECT goal_id, objective, status, token_budget, tokens_used, time_used_seconds, created_at_ms, updated_at_ms FROM thread_goals WHERE thread_id = ?1",
            [&p.thread_id],
            |r| {
                Ok(ExpectedCodexGoalFullRow {
                    goal_id: r.get(0)?,
                    objective: r.get(1)?,
                    status: r.get(2)?,
                    token_budget: r.get(3)?,
                    tokens_used: r.get(4)?,
                    time_used: r.get(5)?,
                    created_ms: r.get(6)?,
                    updated_ms: r.get(7)?,
                })
            },
        ) {
            Ok(row) => Some(row),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };

        let row_matches_expected = |cur: &ExpectedCodexGoalFullRow| -> bool {
            let tuple_ok = p.expected_goal_id.as_deref() == Some(cur.goal_id.as_str())
                && p.expected_status.as_deref() == Some(cur.status.as_str())
                && p.expected_updated_at_ms == Some(cur.updated_ms);
            if !tuple_ok {
                return false;
            }
            if let Some(ref exp_full) = p.expected_full_row {
                cur == exp_full
            } else {
                true
            }
        };

        if p.target_status == PINNED_MERGE_DELETE_SENTINEL {
            match existing_dst {
                Some(ref cur) => {
                    if row_matches_expected(cur) {
                        let deleted = dst.execute(
                            "DELETE FROM thread_goals WHERE thread_id = ?1",
                            [&p.thread_id],
                        )?;
                        if deleted == 0 {
                            withheld_reason = Some(format!(
                                "conditional deletion of destination Codex `/goal` for thread `{}` deleted 0 rows; destination row was not removed",
                                p.thread_id
                            ));
                        }
                    } else {
                        withheld_reason = Some(format!(
                            "destination Codex `/goal` diverged before conditional deletion (found id={} status={} rev={}); preserved destination row without deleting",
                            cur.goal_id, cur.status, cur.updated_ms
                        ));
                    }
                }
                None => {
                    withheld_reason = Some(format!(
                        "destination Codex `/goal` row for thread `{}` was already absent; no row deleted",
                        p.thread_id
                    ));
                }
            }
            return Ok(());
        }

        if existing_dst.is_none() && p.require_existing_row {
            withheld_reason = Some(
                "destination Codex `/goal` row was cleared before commit; refusing to recreate deleted goal and withholding auto-continue".into(),
            );
            return Ok(());
        }

        if let Some(ref cur) = existing_dst {
            let dst_goal_id = cur.goal_id.as_str();
            let dst_status = cur.status.as_str();
            let dst_updated_ms = cur.updated_ms;
            if p.preserve_any_existing_row {
                // Fresh publication lost `EEXIST` to a concurrent writer: this migration never
                // owned the winning destination row, so ALWAYS preserve it regardless of timestamp!
                withheld_reason = Some(format!(
                    "destination Codex `/goal` already contains an independent winning row (id={dst_goal_id} status={dst_status} rev={dst_updated_ms}); preserving winning destination row"
                ));
                return Ok(());
            }
            if p.activate {
                let conflict = match (
                    p.expected_goal_id.as_deref(),
                    p.expected_status.as_deref(),
                    p.expected_updated_at_ms,
                ) {
                    (Some(_), Some(_), Some(_)) => !row_matches_expected(cur),
                    _ => {
                        dst_updated_ms > p.updated_ms
                            || matches!(
                                dst_status.to_ascii_lowercase().as_str(),
                                "complete" | "paused" | "blocked"
                            )
                    }
                };
                if conflict {
                    withheld_reason = Some(format!(
                        "destination Codex `/goal` changed atomically before commit (found id={dst_goal_id} status={dst_status} rev={dst_updated_ms}); preserving destination row and withholding auto-continue"
                    ));
                    return Ok(());
                }
            } else if p.expected_goal_id.is_some()
                && p.expected_status.is_some()
                && p.expected_updated_at_ms.is_some()
            {
                // Full-row CAS-guarded non-activating repair: MUST match the exact row this
                // migration previously wrote so an independent destination decision or field
                // edit (even with an earlier or identical timestamp!) is NEVER overwritten!
                if !row_matches_expected(cur) {
                    withheld_reason = Some(format!(
                        "destination Codex `/goal` diverged before repair (found id={dst_goal_id} status={dst_status} rev={dst_updated_ms}); preserving independent destination row"
                    ));
                    return Ok(());
                }
            } else if dst_updated_ms > p.updated_ms
                || (dst_updated_ms == p.updated_ms
                    && (dst_goal_id != p.goal_id || dst_status != p.target_status))
            {
                withheld_reason = Some(format!(
                    "destination Codex `/goal` holds a newer or diverged row (id={dst_goal_id} status={dst_status} rev={dst_updated_ms}); preserving destination row"
                ));
                return Ok(());
            }
        }

        dst.execute(
            "INSERT INTO thread_goals (thread_id, goal_id, objective, status, token_budget, tokens_used, time_used_seconds, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(thread_id) DO UPDATE SET
               goal_id = excluded.goal_id,
               objective = excluded.objective,
               status = excluded.status,
               token_budget = excluded.token_budget,
               tokens_used = excluded.tokens_used,
               time_used_seconds = excluded.time_used_seconds,
               created_at_ms = excluded.created_at_ms,
               updated_at_ms = excluded.updated_at_ms",
            rusqlite::params![
                p.thread_id,
                p.goal_id,
                p.objective,
                p.target_status,
                p.token_budget,
                p.tokens_used,
                p.time_used,
                p.created_ms,
                p.updated_ms
            ],
        )?;
        if p.activate {
            let _ = dst.execute(
                "DELETE FROM thread_goal_continuation_deferrals WHERE thread_id = ?1",
                [&p.thread_id],
            );
        }
        Ok(())
    })();
    match res {
        Ok(()) => {
            dst.execute_batch("COMMIT;")?;
        }
        Err(e) => {
            let _ = dst.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    if withheld_reason.is_some() || p.target_status == PINNED_MERGE_DELETE_SENTINEL {
        return Ok(withheld_reason);
    }
    // Post-commit full-row readback verification: guarantee ALL 8 goal columns (including
    // replacement goal_id, objective, budget/usage, created_at_ms, updated_at_ms, and status)
    // are durably committed before reporting migration success!
    let verified: (String, String, String, Option<i64>, i64, i64, i64, i64) = dst
        .query_row(
            "SELECT goal_id, objective, status, token_budget, tokens_used, time_used_seconds, created_at_ms, updated_at_ms
             FROM thread_goals WHERE thread_id = ?1",
            [&p.thread_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .with_context(|| format!("post-commit verification failed for thread `{}`", p.thread_id))?;
    if verified.0 != p.goal_id
        || verified.1 != p.objective
        || verified.2 != p.target_status
        || verified.3 != p.token_budget
        || verified.4 != p.tokens_used
        || verified.5 != p.time_used
        || verified.6 != p.created_ms
        || verified.7 != p.updated_ms
    {
        anyhow::bail!(
            "post-commit row mismatch for thread `{}`: got (id={} status={} created={} updated={}), want (id={} status={} created={} updated={})",
            p.thread_id,
            verified.0,
            verified.2,
            verified.6,
            verified.7,
            p.goal_id,
            p.target_status,
            p.created_ms,
            p.updated_ms
        );
    }
    Ok(None)
}

#[cfg(unix)]
fn verify_sqlite_dir_entries_and_journal(
    dir_fd: impl rustix::fd::AsFd,
) -> Result<Option<(u64, u64)>> {
    use rustix::fs::{AtFlags, statat};

    let db_st = match statat(&dir_fd, "goals_1.sqlite", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => anyhow::bail!("statat goals_1.sqlite: {e}"),
    };
    if !rustix::fs::FileType::from_raw_mode(db_st.st_mode).is_file() {
        anyhow::bail!("refusing non-regular goals_1.sqlite");
    }
    for sidecar in [
        "goals_1.sqlite-wal",
        "goals_1.sqlite-shm",
        "goals_1.sqlite-journal",
    ] {
        match statat(&dir_fd, sidecar, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() => {}
            Ok(_) => anyhow::bail!("refusing non-regular SQLite sidecar `{sidecar}`"),
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => anyhow::bail!("statat sidecar `{sidecar}`: {e}"),
        }
    }
    validate_destination_rollback_journal_under_dir_fd(&dir_fd)?;
    Ok(Some((db_st.st_dev as u64, db_st.st_ino as u64)))
}

#[cfg(unix)]
fn verify_locked_source_and_upsert(
    src: Option<(&Connection, &dyn Fn() -> Result<()>)>,
    dst: &Connection,
    p: &PinnedCodexGoalMergePayload,
) -> Result<Option<String>> {
    let (Some(exp_src_id), Some(exp_src_st), Some(exp_src_upd)) = (
        p.verify_source_goal_id.as_deref(),
        p.verify_source_status.as_deref(),
        p.verify_source_updated_at_ms,
    ) else {
        return upsert_goal_row_on_conn(dst, p);
    };

    let (src_conn, verify_src_inode) =
        src.context("locked source SQLite connection required for cross-cage activation")?;
    // Acquire SQLite RESERVED / WAL write lock (`BEGIN IMMEDIATE`) on source `goals_1.sqlite`
    // WITHOUT writing to source, holding it across source-row verification AND destination
    // `COMMIT` so NO concurrent source pause/clear/replacement can serialize ahead of `dst` commit!
    src_conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA busy_timeout = 5000;
         BEGIN IMMEDIATE;",
    )?;
    let result = (|| -> Result<Option<String>> {
        verify_src_inode()?;
        let has_table: bool = src_conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'thread_goals')",
                [],
                |r| r.get::<_, i64>(0),
            )
            .context("inspect locked source goals_1.sqlite schema")?
            != 0;
        if !has_table {
            return Ok(Some(format!(
                "source Codex goals_1.sqlite lost `thread_goals` table before destination activation for thread `{}`; withholding auto-continue",
                p.thread_id
            )));
        }
        let cur = match src_conn.query_row(
            "SELECT goal_id, status, updated_at_ms FROM thread_goals WHERE thread_id = ?1",
            [&p.thread_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        ) {
            Ok(row) => Some(row),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "verify locked source Codex goal row for thread `{}` failed: {e}",
                    p.thread_id
                ));
            }
        };
        match cur {
            Some((gid, st, upd)) if gid == exp_src_id && st == exp_src_st && upd == exp_src_upd => {
                upsert_goal_row_on_conn(dst, p)
            }
            Some((gid, st, upd)) => Ok(Some(format!(
                "source Codex `/goal` changed atomically before destination activation (now id={gid} status={st} rev={upd}); leaving destination non-active and withholding auto-continue"
            ))),
            None => Ok(Some(format!(
                "source Codex `/goal` for thread `{}` was cleared atomically before destination activation; leaving destination non-active and withholding auto-continue",
                p.thread_id
            ))),
        }
    })();
    let _ = src_conn.execute_batch("ROLLBACK;");
    result
}

#[cfg(unix)]
fn write_pinned_merge_output(
    payload: &PinnedCodexGoalMergePayload,
    withheld_reason: Option<String>,
) -> Result<()> {
    let encoded = serde_json::to_vec(&PinnedCodexGoalMergeOutput {
        withheld_reason: withheld_reason.clone(),
    })?;
    if let Some(ref out_path) = payload.output_path {
        crate::cage_fs::write_private_file_0600(out_path, &encoded)?;
    } else if withheld_reason.is_some() {
        println!("{}", String::from_utf8_lossy(&encoded));
    }
    Ok(())
}

/// Single-threaded Unix helper invoked as `berth __internal-merge-codex-goal <payload_path>`
/// with the verified destination `.codex` directory descriptor passed directly on FD 0 (`stdin`).
///
/// Calls `rustix::process::fchdir(stdin)` BEFORE opening relative `"goals_1.sqlite"` with
/// `SQLITE_OPEN_NOFOLLOW`, binding BOTH the main DB and ALL SQLite sidecars (`-wal`/`-shm`/
/// `-journal`) strictly to the kernel-pinned directory inode for the ENTIRE transaction lifetime
/// with ZERO absolute pathname resolution and ZERO `unsafe` code!
#[cfg(unix)]
pub fn run_pinned_codex_goal_merge_helper(payload_path: &Path) -> Result<()> {
    use rustix::fs::{AtFlags, fstat, statat};

    let stdin = std::io::stdin();
    let dir_st = fstat(&stdin).map_err(|e| anyhow::anyhow!("fstat pinned stdin dir_fd: {e}"))?;
    if !rustix::fs::FileType::from_raw_mode(dir_st.st_mode).is_dir() {
        anyhow::bail!("stdin passed to internal codex goal merge helper is not a directory FD");
    }

    let payload_bytes = crate::vault_sync::read_regular_file_no_symlink(payload_path)?;
    let payload: PinnedCodexGoalMergePayload = serde_json::from_slice(&payload_bytes)
        .context("decode internal codex goal merge payload")?;

    // Acquire host-only exclusive cage locks INSIDE THIS CHILD PROCESS before validating
    // sidecars/journals or opening SQLite, holding them through SQLite connection close.
    let mut _child_excl_locks: Vec<fs::File> = Vec::with_capacity(payload.macos_lock_dirs.len());
    for lock_dir in &payload.macos_lock_dirs {
        _child_excl_locks.push(crate::cage_fs::try_acquire_cage_host_exclusive_lock(
            lock_dir,
        )?);
    }

    let verify_entries = || -> Result<()> {
        if verify_sqlite_dir_entries_and_journal(&stdin)?.is_none() {
            anyhow::bail!("destination goals_1.sqlite vanished in pinned helper");
        }
        Ok(())
    };
    verify_entries()?;

    let src_lock_ctx: Option<(rustix::fd::OwnedFd, Connection, (u64, u64))> = if payload
        .verify_source_goal_id
        .is_some()
    {
        let src_dir = payload
            .macos_source_codex_dir
            .as_ref()
            .context("macos_source_codex_dir required when verify_source_goal_id is set")?;
        let (src_anchor, src_rel) = codex_home_anchor_and_rel(src_dir);
        let src_dir_fd = match crate::cage_fs::open_dir_fd_pinned(src_anchor, src_rel, false) {
            Ok(fd) => fd,
            Err(_) => {
                write_pinned_merge_output(
                    &payload,
                    Some(format!(
                        "source Codex directory {} disappeared before destination activation; withholding auto-continue",
                        src_dir.display()
                    )),
                )?;
                return Ok(());
            }
        };
        let Some(src_id) = verify_sqlite_dir_entries_and_journal(&src_dir_fd)? else {
            write_pinned_merge_output(
                &payload,
                Some(format!(
                    "source Codex goals_1.sqlite disappeared before destination activation for thread `{}`; withholding auto-continue",
                    payload.thread_id
                )),
            )?;
            return Ok(());
        };
        let src_canon = fs::canonicalize(src_dir)?;
        let src_conn = Connection::open_with_flags(
            src_canon.join("goals_1.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let _ = src_conn.execute_batch("PRAGMA trusted_schema = OFF;");
        Some((src_dir_fd, src_conn, src_id))
    } else {
        None
    };

    // Permanently bind this single-threaded helper's CWD to the verified directory inode!
    rustix::process::fchdir(&stdin)
        .map_err(|e| anyhow::anyhow!("fchdir to kernel-pinned destination .codex dir_fd: {e}"))?;

    let conn = Connection::open_with_flags(
        "goals_1.sqlite",
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let _ = conn.execute_batch("PRAGMA trusted_schema = OFF;");
    let withheld_reason = if let Some((ref sfd, ref sconn, (sdev, sino))) = src_lock_ctx {
        let check_src = || -> Result<()> {
            let st = statat(sfd, "goals_1.sqlite", AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| anyhow::anyhow!("statat locked source goals_1.sqlite: {e}"))?;
            if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file()
                || st.st_dev as u64 != sdev
                || st.st_ino as u64 != sino
            {
                anyhow::bail!("source goals_1.sqlite changed identity during locked verification");
            }
            Ok(())
        };
        verify_locked_source_and_upsert(Some((sconn, &check_src)), &conn, &payload)?
    } else {
        upsert_goal_row_on_conn(&conn, &payload)?
    };
    drop(conn);
    drop(src_lock_ctx);
    verify_entries()?;
    drop(_child_excl_locks);
    write_pinned_merge_output(&payload, withheld_reason)?;
    Ok(())
}

#[cfg(not(test))]
fn parse_pinned_merge_withheld_stdout(stdout: &[u8]) -> Result<Option<String>> {
    let text = String::from_utf8_lossy(stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        anyhow::bail!("pinned codex goal merge helper produced empty stdout");
    }
    let parsed =
        serde_json::from_str::<PinnedCodexGoalMergeOutput>(trimmed).with_context(|| {
            format!(
                "pinned codex goal merge helper produced malformed JSON stdout: {}",
                trimmed.chars().take(200).collect::<String>()
            )
        })?;
    Ok(parsed.withheld_reason)
}

/// Merges `payload` into an existing destination `goals_1.sqlite` inside `new_codex_home`,
/// holding host-only exclusive cage locks and SQLite `BEGIN IMMEDIATE` across verification
/// and destination `COMMIT` inside a single-threaded child helper.
#[cfg(unix)]
fn merge_existing_destination_goals_sqlite_pinned(
    new_anchor: &Path,
    new_rel: &[&str],
    new_codex_home: &Path,
    src_codex_home: Option<&Path>,
    payload: &PinnedCodexGoalMergePayload,
) -> Result<Option<String>> {
    #[cfg(any(not(test), target_os = "macos"))]
    let collect_lock_dirs = || -> Result<Vec<PathBuf>> {
        let mut dirs = crate::cage_fs::cage_host_lock_dirs_for_home(new_anchor)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if payload.verify_source_goal_id.is_some()
            && let Some(src_home) = src_codex_home
        {
            let (src_anchor, _) = codex_home_anchor_and_rel(src_home);
            let src_dirs = crate::cage_fs::cage_host_lock_dirs_for_home(src_anchor)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            for d in src_dirs {
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
        }
        dirs.sort();
        dirs.dedup();
        Ok(dirs)
    };

    #[cfg(all(target_os = "macos", test))]
    let _cage_excl_locks: Vec<fs::File> = {
        let lock_dirs = collect_lock_dirs()?;
        let mut locks = Vec::with_capacity(lock_dirs.len());
        for d in &lock_dirs {
            locks.push(crate::cage_fs::try_acquire_cage_host_exclusive_lock(d)?);
        }
        locks
    };

    let dir_fd = crate::cage_fs::open_dir_fd_pinned(new_anchor, new_rel, true)?;
    let has_db = crate::cage_fs::verify_regular_or_absent_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
    if !has_db {
        anyhow::bail!("destination goals_1.sqlite vanished before pinned merge");
    }
    for sidecar in [
        "goals_1.sqlite-wal",
        "goals_1.sqlite-shm",
        "goals_1.sqlite-journal",
    ] {
        let _ = crate::cage_fs::verify_regular_or_absent_under_dir_fd(&dir_fd, sidecar)?;
    }
    // Reject any persisted destination rollback journal carrying SQLite's super-journal trailer
    // BEFORE spawning the helper or opening SQLite read-write!
    validate_destination_rollback_journal_under_dir_fd(&dir_fd)?;

    #[cfg(not(test))]
    {
        let _ = new_codex_home;
        let mut child_payload = payload.clone();
        child_payload.macos_lock_dirs = collect_lock_dirs()?;
        if child_payload.verify_source_goal_id.is_some() {
            child_payload.macos_source_codex_dir = src_codex_home.map(Path::to_path_buf);
        }
        let tmp = crate::cage_fs::create_private_tempdir("berth-goals-merge-")?;
        let payload_path = tmp.path().join("payload.json");
        let payload_bytes = serde_json::to_vec(&child_payload)?;
        crate::cage_fs::write_private_file_0600(&payload_path, &payload_bytes)?;
        let exe = std::env::current_exe().context("resolve current berth executable")?;
        let out = std::process::Command::new(exe)
            .arg("__internal-merge-codex-goal")
            .arg(&payload_path)
            .stdin(std::process::Stdio::from(dir_fd))
            .output()
            .context("spawn pinned codex goal merge helper")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!(
                "pinned codex goal merge helper failed ({}): {}",
                out.status,
                stderr.trim()
            );
        }
        return parse_pinned_merge_withheld_stdout(&out.stdout);
    }

    #[cfg(test)]
    {
        // Inside `cargo test --lib`, `current_exe()` is the unit-test harness (not `berth`),
        // so unit tests verify the EXACT same locked-source + in-place WAL merge directly while
        // `tests/berth_cli_test.rs` exercises the compiled `berth __internal-merge-codex-goal` binary!
        use rustix::fs::{AtFlags, statat};
        use std::os::unix::fs::MetadataExt as _;

        let src_lock_ctx: Option<(Vec<fs::File>, rustix::fd::OwnedFd, Connection, (u64, u64))> =
            if payload.verify_source_goal_id.is_some() {
                let src_home = src_codex_home
                    .context("source codex home required for cross-cage locked activation")?;
                let (old_anchor, old_rel) = codex_home_anchor_and_rel(src_home);
                #[cfg(target_os = "linux")]
                let src_excl_locks: Vec<fs::File> = {
                    let mut lock_dirs = crate::cage_fs::cage_host_lock_dirs_for_home(old_anchor)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    lock_dirs.sort();
                    lock_dirs.dedup();
                    let mut locks = Vec::with_capacity(lock_dirs.len());
                    for d in &lock_dirs {
                        match crate::cage_fs::try_acquire_cage_host_exclusive_lock(d) {
                            Ok(lf) => locks.push(lf),
                            Err(_) => {
                                return Ok(Some(
                                    "source cage has an active concurrent Berth session holding .cage-host-access.lock; leaving destination non-active and withholding automatic activation".into(),
                                ));
                            }
                        }
                    }
                    locks
                };
                #[cfg(not(target_os = "linux"))]
                let src_excl_locks: Vec<fs::File> = Vec::new();
                let src_dir_fd = match crate::cage_fs::open_dir_fd_pinned(
                    old_anchor, old_rel, false,
                ) {
                    Ok(fd) => fd,
                    Err(_) => {
                        return Ok(Some(format!(
                            "source Codex directory {} disappeared before destination activation; withholding auto-continue",
                            src_home.display()
                        )));
                    }
                };
                let Some(src_id) = verify_sqlite_dir_entries_and_journal(&src_dir_fd)? else {
                    return Ok(Some(format!(
                        "source Codex goals_1.sqlite disappeared before destination activation for thread `{}`; withholding auto-continue",
                        payload.thread_id
                    )));
                };
                let src_canon = fs::canonicalize(src_home)?;
                let src_conn = Connection::open_with_flags(
                    src_canon.join("goals_1.sqlite"),
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_NOFOLLOW
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                let _ = src_conn.execute_batch("PRAGMA trusted_schema = OFF;");
                Some((src_excl_locks, src_dir_fd, src_conn, src_id))
            } else {
                None
            };

        let canon_dir = fs::canonicalize(new_codex_home)?;
        let st_fd = rustix::fs::fstat(&dir_fd)
            .map_err(|e| anyhow::anyhow!("fstat pinned destination codex dir: {e}"))?;
        let st_path = fs::symlink_metadata(&canon_dir)?;
        if st_path.file_type().is_symlink()
            || st_fd.st_dev as u64 != st_path.dev()
            || st_fd.st_ino as u64 != st_path.ino()
        {
            anyhow::bail!(
                "destination codex dir {} changed identity after pinning",
                new_codex_home.display()
            );
        }
        let open_path = canon_dir.join("goals_1.sqlite");
        let conn = Connection::open_with_flags(
            &open_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let _ = conn.execute_batch("PRAGMA trusted_schema = OFF;");
        let withheld = if let Some((_, ref sfd, ref sconn, (sdev, sino))) = src_lock_ctx {
            let check_src = || -> Result<()> {
                let st = statat(sfd, "goals_1.sqlite", AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| anyhow::anyhow!("statat locked source goals_1.sqlite: {e}"))?;
                if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file()
                    || st.st_dev as u64 != sdev
                    || st.st_ino as u64 != sino
                {
                    anyhow::bail!(
                        "source goals_1.sqlite changed identity during locked verification"
                    );
                }
                Ok(())
            };
            verify_locked_source_and_upsert(Some((sconn, &check_src)), &conn, payload)?
        } else {
            upsert_goal_row_on_conn(&conn, payload)?
        };
        drop(conn);
        drop(src_lock_ctx);
        drop(dir_fd);
        Ok(withheld)
    }
}

#[derive(Debug, Clone)]
struct SourceGoalFullRow {
    goal_id: String,
    objective: String,
    status: String,
    token_budget: Option<i64>,
    tokens_used: i64,
    time_used: i64,
    created_ms: i64,
    updated_ms: i64,
}

impl SourceGoalFullRow {
    fn rev_tuple(&self) -> (String, String, i64) {
        (self.goal_id.clone(), self.status.clone(), self.updated_ms)
    }

    /// Copies ALL 8 replacement fields for a withheld/reconciled non-activating write,
    /// clamping any unverified `"active"` replacement status to `"paused"` so a superseded
    /// replacement can NEVER be published durably `active`!
    fn apply_to_payload_non_activating(&self, p: &mut PinnedCodexGoalMergePayload) {
        p.goal_id = self.goal_id.clone();
        p.objective = self.objective.clone();
        p.target_status = if self.status.eq_ignore_ascii_case("active") {
            "paused".to_string()
        } else {
            self.status.clone()
        };
        p.token_budget = self.token_budget;
        p.tokens_used = self.tokens_used;
        p.time_used = self.time_used;
        p.created_ms = self.created_ms;
        p.updated_ms = self.updated_ms;
        p.activate = false;
        p.verify_source_goal_id = None;
        p.verify_source_status = None;
        p.verify_source_updated_at_ms = None;
    }
}

fn read_source_goal_full_row(
    old_codex_home: &Path,
    thread_id: &str,
) -> Result<Option<SourceGoalFullRow>> {
    let Some((_tmp, conn)) = stage_codex_sqlite_readonly(old_codex_home)? else {
        return Ok(None);
    };
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'thread_goals')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .context("inspect source goals_1.sqlite schema")?
        != 0;
    if !has_table {
        return Ok(None);
    }
    match conn.query_row(
        "SELECT goal_id, objective, status, token_budget, tokens_used, time_used_seconds, created_at_ms, updated_at_ms
         FROM thread_goals WHERE thread_id = ?1",
        [thread_id],
        |r| {
            Ok(SourceGoalFullRow {
                goal_id: r.get(0)?,
                objective: r.get(1)?,
                status: r.get(2)?,
                token_budget: r.get(3)?,
                tokens_used: r.get(4)?,
                time_used: r.get(5)?,
                created_ms: r.get(6)?,
                updated_ms: r.get(7)?,
            })
        },
    ) {
        Ok(row) => Ok(Some(row)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(anyhow::anyhow!(
            "re-read source Codex goal row for thread `{thread_id}` failed: {e}"
        )),
    }
}

fn migrate_codex_goal_row(
    old_codex_home: &Path,
    new_codex_home: &Path,
    thread_id: &str,
    activate: bool,
    expect_goal_row: bool,
    expected_goal: Option<&InspectedCodexGoal>,
) -> Result<Option<String>> {
    let old_canon =
        fs::canonicalize(old_codex_home).unwrap_or_else(|_| old_codex_home.to_path_buf());
    let new_canon =
        fs::canonicalize(new_codex_home).unwrap_or_else(|_| new_codex_home.to_path_buf());
    let same_cage = old_canon == new_canon;

    // Serialize BOTH source and destination migrations in canonical path order BEFORE snapshotting
    // source `goals_1.sqlite` (and on macOS hold host-only exclusive cage locks on the source
    // cage during snapshotting/fresh-DB staging; dropped before spawning the child merge helper
    // which acquires BOTH source + destination exclusive locks + SQLite `BEGIN IMMEDIATE`).
    let mut lock_targets: Vec<&Path> = if same_cage {
        vec![new_codex_home]
    } else if old_canon <= new_canon {
        vec![old_codex_home, new_codex_home]
    } else {
        vec![new_codex_home, old_codex_home]
    };
    let mut _mig_locks: Vec<GoalsMigrationLock> = Vec::with_capacity(lock_targets.len());
    for target in lock_targets.drain(..) {
        _mig_locks.push(GoalsMigrationLock::acquire(target)?);
    }
    #[cfg(target_os = "macos")]
    let mut _src_cage_excl_locks: Vec<fs::File> = if !same_cage {
        let (old_anchor, _) = codex_home_anchor_and_rel(old_codex_home);
        let (new_anchor_pre, _) = codex_home_anchor_and_rel(new_codex_home);
        let src_dirs = crate::cage_fs::cage_host_lock_dirs_for_home(old_anchor)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let dst_dirs = crate::cage_fs::cage_host_lock_dirs_for_home(new_anchor_pre)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut locks = Vec::with_capacity(src_dirs.len());
        for d in &src_dirs {
            if !dst_dirs.contains(d) {
                locks.push(crate::cage_fs::try_acquire_cage_host_exclusive_lock(d)?);
            }
        }
        locks
    } else {
        Vec::new()
    };

    // Stage a transactionally consistent snapshot of source `goals_1.sqlite` (+ `-wal`) strictly
    // via pinned `dir_fd` reads into a private `0700`/`0600` host `TempDir` BEFORE opening SQLite!
    let Some((_src_tmp, src)) = stage_codex_sqlite_readonly(old_codex_home)? else {
        if expect_goal_row {
            anyhow::bail!(
                "expected active Codex goal for thread `{thread_id}`, but source {} is absent",
                old_codex_home.join("goals_1.sqlite").display()
            );
        }
        return Ok(None);
    };
    let has_table: bool = src
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'thread_goals')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .context("inspect source goals_1.sqlite schema")?
        != 0;
    if !has_table {
        if expect_goal_row {
            anyhow::bail!(
                "expected active Codex goal for thread `{thread_id}`, but source goals_1.sqlite lacks `thread_goals` table"
            );
        }
        return Ok(None);
    }
    let row = match src.query_row(
        "SELECT goal_id, objective, status, token_budget, tokens_used, time_used_seconds, created_at_ms, updated_at_ms
         FROM thread_goals WHERE thread_id = ?1",
        [thread_id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        },
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            if expected_goal.is_some() {
                return Ok(Some(format!(
                    "source Codex `/goal` row for thread `{thread_id}` was cleared after inspection; refusing to recreate deleted goal and withholding auto-continue"
                )));
            }
            if expect_goal_row {
                anyhow::bail!(
                    "expected active Codex goal row for thread `{thread_id}` missing from source goals_1.sqlite"
                );
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "read source Codex goal row for thread `{thread_id}` failed: {e}"
            ));
        }
    };
    let (
        goal_id,
        objective,
        old_status,
        token_budget,
        tokens_used,
        time_used,
        created_ms,
        updated_ms,
    ) = row;
    let snap_source_rev = (goal_id.clone(), old_status.clone(), updated_ms);
    let mut effective_activate = activate;
    let mut activation_withheld_reason: Option<String> = None;
    if activate {
        if let Some(exp) = expected_goal {
            if goal_id != exp.goal_id || old_status != exp.status || updated_ms != exp.updated_at_ms
            {
                effective_activate = false;
                activation_withheld_reason = Some(format!(
                    "Codex `/goal` changed between inspection and migration (was id={} status={} rev={}, now id={} status={} rev={}); preserving non-active status and withholding auto-continue",
                    exp.goal_id, exp.status, exp.updated_at_ms, goal_id, old_status, updated_ms
                ));
            }
        } else if old_status.eq_ignore_ascii_case("complete") {
            effective_activate = false;
            activation_withheld_reason = Some(
                "Codex `/goal` became `complete` before migration; preserving status and withholding auto-continue".into(),
            );
        }
    }
    let target_status = if effective_activate {
        "active".to_string()
    } else if !same_cage && old_status.eq_ignore_ascii_case("active") {
        // NEVER publish an unverified replacement or non-activated cross-cage row as `active`!
        "paused".to_string()
    } else {
        old_status
    };
    let mut payload = PinnedCodexGoalMergePayload {
        thread_id: thread_id.to_string(),
        goal_id,
        objective,
        target_status,
        token_budget,
        tokens_used,
        time_used,
        created_ms,
        updated_ms,
        activate: effective_activate,
        expected_goal_id: expected_goal.map(|g| g.goal_id.clone()),
        expected_status: expected_goal.map(|g| g.status.clone()),
        expected_updated_at_ms: expected_goal.map(|g| g.updated_at_ms),
        expected_full_row: None,
        require_existing_row: same_cage && (expected_goal.is_some() || expect_goal_row),
        preserve_any_existing_row: false,
        macos_lock_dirs: Vec::new(),
        verify_source_goal_id: None,
        verify_source_status: None,
        verify_source_updated_at_ms: None,
        output_path: None,
        macos_source_codex_dir: None,
    };

    let (new_anchor, new_rel) = codex_home_anchor_and_rel(new_codex_home);

    #[cfg(unix)]
    {
        let dir_fd = crate::cage_fs::open_dir_fd_pinned(new_anchor, new_rel, true)?;
        let already_exists =
            crate::cage_fs::verify_regular_or_absent_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
        drop(dir_fd);

        if !already_exists && same_cage && payload.require_existing_row {
            // Whole-DB disappearance after inspection on the same cage MUST withhold activation
            // instead of publishing a freshly created DB!
            return Ok(Some(format!(
                "same-cage Codex goals_1.sqlite for thread `{thread_id}` disappeared after inspection; refusing to recreate deleted goal and withholding auto-continue"
            )));
        }

        let mut published_new = false;
        let mut published_paused_pending_promote = false;
        let mut lost_fresh_publication = false;
        if !already_exists {
            // On macOS fresh publication (which does not spawn the child helper), lock ALL
            // destination lock dirs across source verification and atomic DB publication, then
            // drop before any EEXIST or paused-to-active merge!
            #[cfg(target_os = "macos")]
            let _fresh_dst_excl_locks: Vec<fs::File> = {
                let dst_dirs = crate::cage_fs::cage_host_lock_dirs_for_home(new_anchor)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let mut locks = Vec::with_capacity(dst_dirs.len());
                for d in &dst_dirs {
                    locks.push(crate::cage_fs::try_acquire_cage_host_exclusive_lock(d)?);
                }
                locks
            };

            let stage_and_read =
                |stage_payload: &PinnedCodexGoalMergePayload| -> Result<(Vec<u8>, Option<String>)> {
                    let dst_tmp = crate::cage_fs::create_private_tempdir("berth-codex-goals-dst-")?;
                    let staged_dst = dst_tmp.path().join("goals_1.sqlite");
                    let vacuum_ok = src
                        .execute("VACUUM INTO ?1", [staged_dst.to_string_lossy().as_ref()])
                        .is_ok()
                        && staged_dst.is_file();
                    if vacuum_ok {
                        let mut dst = Connection::open(&staged_dst)?;
                        let tx = dst.transaction()?;
                        let _ = tx.execute("DELETE FROM thread_goal_continuation_deferrals", []);
                        tx.execute("DELETE FROM thread_goals", [])?;
                        tx.commit()?;
                    }
                    let withheld = {
                        let dst = Connection::open(&staged_dst)?;
                        let w = upsert_goal_row_on_conn(&dst, stage_payload)?;
                        let _ = dst.execute_batch("PRAGMA journal_mode = DELETE; VACUUM;");
                        w
                    };
                    if withheld.is_some() {
                        return Ok((Vec::new(), withheld));
                    }
                    Ok((fs::read(&staged_dst)?, None))
                };

            // For cross-cage activation into an empty destination, publish the fresh DB with
            // `status = 'paused'` FIRST so parent termination between publication and locked
            // promotion can NEVER leave a stale `active` row behind! Promotion to `active` runs
            // through the locked pinned helper holding `BEGIN IMMEDIATE` on source `goals_1.sqlite`.
            let mut initial_payload = payload.clone();
            if !same_cage && effective_activate {
                initial_payload.activate = false;
                initial_payload.target_status = "paused".to_string();
            }
            let (mut final_bytes, staged_withheld) = stage_and_read(&initial_payload)?;
            if let Some(reason) = staged_withheld {
                return Ok(Some(reason));
            }

            // Re-validate full source row IMMEDIATELY BEFORE `publish_new_file_atomically_under_cage_dir`!
            let mut prepub_replacement_info: Option<(String, String, i64, String)> = None;
            if !same_cage && effective_activate {
                match read_source_goal_full_row(old_codex_home, thread_id)? {
                    Some(cur) if cur.rev_tuple() == snap_source_rev => {}
                    Some(cur) => {
                        effective_activate = false;
                        // Clamps any `"active"` replacement to `"paused"` so a prepublication
                        // replacement is NEVER published durably `active`!
                        cur.apply_to_payload_non_activating(&mut payload);
                        // Clear stale inspection expected_* so fallback EEXIST merge uses
                        // non-activating timestamp/divergence comparison rather than old CAS.
                        payload.expected_goal_id = None;
                        payload.expected_status = None;
                        payload.expected_updated_at_ms = None;
                        prepub_replacement_info = Some((
                            cur.goal_id,
                            cur.status,
                            cur.updated_ms,
                            payload.target_status.clone(),
                        ));
                        let (rebuilt_bytes, rebuilt_withheld) = stage_and_read(&payload)?;
                        if let Some(reason) = rebuilt_withheld {
                            return Ok(Some(reason));
                        }
                        final_bytes = rebuilt_bytes;
                    }
                    None => {
                        return Ok(Some(format!(
                            "source Codex `/goal` for thread `{thread_id}` was cleared before cross-cage publication; refusing to publish deleted goal and withholding auto-continue"
                        )));
                    }
                }
            }
            if crate::cage_fs::publish_new_file_atomically_under_cage_dir(
                new_anchor,
                new_rel,
                "goals_1.sqlite",
                &final_bytes,
            )? {
                published_new = true;
                published_paused_pending_promote = !same_cage && effective_activate;
                if let Some((gid, st, upd, written_st)) = prepub_replacement_info.take() {
                    activation_withheld_reason = Some(format!(
                        "source Codex `/goal` changed before cross-cage publication (now id={gid} status={st} rev={upd}); published non-active ({written_st}) and withheld auto-continue"
                    ));
                }
            } else {
                // Another writer won fresh publication (`EEXIST`): mark ONLY the initial
                // fallback merge with `preserve_any_existing_row = true` so we preserve any
                // row the winning writer created for `thread_id`, while leaving `payload`
                // clean so post-commit repair can still reconcile our own newly inserted row
                // if the winner's DB held only a different thread!
                lost_fresh_publication = true;
                if let Some((gid, st, upd, written_st)) = prepub_replacement_info.take() {
                    activation_withheld_reason = Some(format!(
                        "source Codex `/goal` changed before cross-cage publication (now id={gid} status={st} rev={upd}); merged non-active ({written_st}) into existing destination and withheld auto-continue"
                    ));
                }
            }
            #[cfg(target_os = "macos")]
            drop(_fresh_dst_excl_locks);
            // Explicit `EEXIST` from `linkat` (destination writer created `goals_1.sqlite` first):
            // fall through to the kernel-pinned SQLite merge!
        }

        // Release parent-held macOS source cage locks before spawning the child merge helper,
        // which acquires BOTH source + destination cage locks exclusively AND holds SQLite
        // `BEGIN IMMEDIATE` on source `goals_1.sqlite` across verification + destination COMMIT!
        #[cfg(target_os = "macos")]
        _src_cage_excl_locks.clear();

        let format_repair_outcome = |cur: &SourceGoalFullRow,
                                     written_status: &str,
                                     repair_withheld: Option<String>,
                                     phase: &str|
         -> String {
            match repair_withheld {
                None => format!(
                    "source Codex `/goal` changed {phase} (now id={} status={} rev={}); reconciled full goal row (status={written_status}) and withheld auto-continue",
                    cur.goal_id, cur.status, cur.updated_ms
                ),
                Some(detail) => format!(
                    "source Codex `/goal` changed {phase} (now id={} status={} rev={}); destination reconciliation withheld ({detail}); auto-continue withheld",
                    cur.goal_id, cur.status, cur.updated_ms
                ),
            }
        };
        let format_delete_outcome = |delete_withheld: Option<String>, phase: &str| -> String {
            match delete_withheld {
                None => format!(
                    "source Codex `/goal` for thread `{thread_id}` was cleared {phase}; removed destination row and withheld auto-continue"
                ),
                Some(detail) => format!(
                    "source Codex `/goal` for thread `{thread_id}` was cleared {phase}; destination deletion did not remove row ({detail}); auto-continue withheld"
                ),
            }
        };

        let dst_withheld = if published_new && !published_paused_pending_promote {
            None
        } else if published_paused_pending_promote {
            // Atomically promote `paused -> active` while the pinned helper holds BOTH exclusive
            // source cage lock AND `BEGIN IMMEDIATE` on source `goals_1.sqlite`, verifying
            // `snap_source_rev` verbatim BEFORE `dst` commits!
            let mut promote_payload = payload.clone();
            promote_payload.expected_goal_id = Some(payload.goal_id.clone());
            promote_payload.expected_status = Some("paused".into());
            promote_payload.expected_updated_at_ms = Some(payload.updated_ms);
            promote_payload.expected_full_row =
                Some(ExpectedCodexGoalFullRow::from_payload(&payload, "paused"));
            promote_payload.require_existing_row = true;
            promote_payload.verify_source_goal_id = Some(snap_source_rev.0.clone());
            promote_payload.verify_source_status = Some(snap_source_rev.1.clone());
            promote_payload.verify_source_updated_at_ms = Some(snap_source_rev.2);
            let promote_withheld = merge_existing_destination_goals_sqlite_pinned(
                new_anchor,
                new_rel,
                new_codex_home,
                Some(old_codex_home),
                &promote_payload,
            )?;
            if let Some(reason) = promote_withheld {
                // Promotion did NOT activate `dst` (stays `paused`). Re-read source to CAS-repair
                // ONLY if destination still holds the exact staged `paused` row we wrote!
                match read_source_goal_full_row(old_codex_home, thread_id)? {
                    Some(cur) if cur.rev_tuple() != snap_source_rev => {
                        let mut reconcile_payload = payload.clone();
                        cur.apply_to_payload_non_activating(&mut reconcile_payload);
                        reconcile_payload.require_existing_row = true;
                        reconcile_payload.expected_goal_id = Some(payload.goal_id.clone());
                        reconcile_payload.expected_status = Some("paused".into());
                        reconcile_payload.expected_updated_at_ms = Some(payload.updated_ms);
                        reconcile_payload.expected_full_row =
                            Some(ExpectedCodexGoalFullRow::from_payload(&payload, "paused"));
                        let repair_withheld = merge_existing_destination_goals_sqlite_pinned(
                            new_anchor,
                            new_rel,
                            new_codex_home,
                            None,
                            &reconcile_payload,
                        )
                        .context("reconcile staged destination Codex goal after source change")?;
                        return Ok(Some(format_repair_outcome(
                            &cur,
                            &reconcile_payload.target_status,
                            repair_withheld,
                            "before destination activation",
                        )));
                    }
                    None => {
                        let mut delete_payload = payload.clone();
                        delete_payload.activate = false;
                        delete_payload.target_status = PINNED_MERGE_DELETE_SENTINEL.into();
                        delete_payload.expected_goal_id = Some(payload.goal_id.clone());
                        delete_payload.expected_status = Some("paused".into());
                        delete_payload.expected_updated_at_ms = Some(payload.updated_ms);
                        delete_payload.expected_full_row =
                            Some(ExpectedCodexGoalFullRow::from_payload(&payload, "paused"));
                        let delete_withheld = merge_existing_destination_goals_sqlite_pinned(
                            new_anchor,
                            new_rel,
                            new_codex_home,
                            None,
                            &delete_payload,
                        )
                        .context("delete staged destination Codex goal after source clear")?;
                        return Ok(Some(format_delete_outcome(
                            delete_withheld,
                            "before destination activation",
                        )));
                    }
                    _ => Some(reason),
                }
            } else {
                None
            }
        } else {
            let mut merge_payload = payload.clone();
            merge_payload.preserve_any_existing_row = lost_fresh_publication;
            let src_for_merge = if !same_cage && effective_activate {
                merge_payload.verify_source_goal_id = Some(snap_source_rev.0.clone());
                merge_payload.verify_source_status = Some(snap_source_rev.1.clone());
                merge_payload.verify_source_updated_at_ms = Some(snap_source_rev.2);
                Some(old_codex_home)
            } else {
                None
            };
            merge_existing_destination_goals_sqlite_pinned(
                new_anchor,
                new_rel,
                new_codex_home,
                src_for_merge,
                &merge_payload,
            )?
        };

        // Defense-in-depth post-commit source check: CAS-guarded against the exact `active` row
        // this migration committed so repair can NEVER resurrect a cleared destination row or
        // overwrite an independent destination decision!
        if !same_cage && effective_activate && dst_withheld.is_none() {
            match read_source_goal_full_row(old_codex_home, thread_id)? {
                Some(cur) if cur.rev_tuple() == snap_source_rev => {}
                Some(cur) => {
                    let mut reconcile_payload = payload.clone();
                    cur.apply_to_payload_non_activating(&mut reconcile_payload);
                    reconcile_payload.require_existing_row = true;
                    reconcile_payload.expected_goal_id = Some(payload.goal_id.clone());
                    reconcile_payload.expected_status = Some("active".into());
                    reconcile_payload.expected_updated_at_ms = Some(payload.updated_ms);
                    reconcile_payload.expected_full_row =
                        Some(ExpectedCodexGoalFullRow::from_payload(&payload, "active"));
                    let repair_withheld = merge_existing_destination_goals_sqlite_pinned(
                        new_anchor,
                        new_rel,
                        new_codex_home,
                        None,
                        &reconcile_payload,
                    )
                    .context("reconcile destination Codex goal after concurrent source update")?;
                    return Ok(Some(format_repair_outcome(
                        &cur,
                        &reconcile_payload.target_status,
                        repair_withheld,
                        "during cross-cage publication",
                    )));
                }
                None => {
                    let mut delete_payload = payload.clone();
                    delete_payload.activate = false;
                    delete_payload.target_status = PINNED_MERGE_DELETE_SENTINEL.into();
                    delete_payload.expected_goal_id = Some(payload.goal_id.clone());
                    delete_payload.expected_status = Some("active".into());
                    delete_payload.expected_updated_at_ms = Some(payload.updated_ms);
                    delete_payload.expected_full_row =
                        Some(ExpectedCodexGoalFullRow::from_payload(&payload, "active"));
                    let delete_withheld = merge_existing_destination_goals_sqlite_pinned(
                        new_anchor,
                        new_rel,
                        new_codex_home,
                        None,
                        &delete_payload,
                    )
                    .context(
                        "delete activated destination Codex goal after concurrent source clear",
                    )?;
                    return Ok(Some(format_delete_outcome(
                        delete_withheld,
                        "during cross-cage publication",
                    )));
                }
            }
        }

        // Actual merge outcome (`dst_withheld`) takes precedence over prepublication context!
        Ok(dst_withheld.or(activation_withheld_reason))
    }

    #[cfg(not(unix))]
    {
        let _ = (new_anchor, new_rel, payload, activation_withheld_reason);
        anyhow::bail!(
            "refusing unpinned non-Unix destination goals_1.sqlite migration under {}; run inside Berth Micro-VM",
            new_codex_home.display()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LastTurnKind {
    None,
    UserPrompt(String),
    ToolResult,
    Assistant,
}

fn is_human_blocking_tool(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "askuserquestion"
            | "ask_user_question"
            | "ask_question"
            | "ask_user"
            | "request_user_input"
            | "exitplanmode"
            | "exit_plan_mode"
            | "request_feedback"
    )
}

fn is_synthetic_claude_user_text(text: &str) -> bool {
    let t = text.trim();
    t.is_empty()
        || t.starts_with("<command-name>")
        || t.starts_with("A session-scoped Stop hook is now active")
        || t.starts_with("<system-reminder>")
}

fn extract_codex_message_text(content: Option<&serde_json::Value>) -> String {
    let Some(c) = content else {
        return String::new();
    };
    if let Some(s) = c.as_str() {
        return s.to_string();
    }
    if let Some(arr) = c.as_array() {
        let mut out = String::new();
        for item in arr {
            if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(t);
            }
        }
        return out;
    }
    String::new()
}

fn unwrap_user_request_tags(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(s) = trimmed.strip_prefix("<USER_REQUEST>") {
        if let Some(inner) = s.strip_suffix("</USER_REQUEST>") {
            return inner.trim();
        }
    }
    trimmed
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn matching_files_checked<F>(
    root: &Path,
    min_mtime: Option<SystemTime>,
    mut pred: F,
) -> Result<Vec<PathBuf>>
where
    F: FnMut(&Path) -> bool,
{
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => anyhow::bail!(
            "expected directory at {}, found non-directory",
            root.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
    }
    let mut matches: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry_res in walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(6)
        .into_iter()
    {
        let entry = entry_res
            .map_err(|e| anyhow::anyhow!("walkdir error under {}: {e}", root.display()))?;
        let p = entry.path();
        if !entry.file_type().is_file() || !pred(p) {
            continue;
        }
        let meta = entry
            .metadata()
            .map_err(|e| anyhow::anyhow!("metadata error for {}: {e}", p.display()))?;
        let mtime = meta
            .modified()
            .with_context(|| format!("mtime error for {}", p.display()))?;
        if let Some(min_t) = min_mtime
            && mtime < min_t
        {
            continue;
        }
        matches.push((mtime, p.to_path_buf()));
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(matches.into_iter().map(|(_, p)| p).collect())
}

fn matching_files<F>(root: &Path, min_mtime: Option<SystemTime>, mut pred: F) -> Vec<PathBuf>
where
    F: FnMut(&Path) -> bool,
{
    if !root.is_dir() {
        return Vec::new();
    }
    let mut matches: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(6)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if !entry.file_type().is_file() || !pred(p) {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if let Some(min_t) = min_mtime
            && mtime < min_t
        {
            continue;
        }
        matches.push((mtime, p.to_path_buf()));
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0));
    matches.into_iter().map(|(_, p)| p).collect()
}

fn matching_direct_files<F>(dir: &Path, min_mtime: Option<SystemTime>, mut pred: F) -> Vec<PathBuf>
where
    F: FnMut(&Path) -> bool,
{
    if !dir.is_dir() {
        return Vec::new();
    }
    let threshold = min_mtime.map(|t| t.checked_sub(Duration::from_secs(2)).unwrap_or(t));
    let mut matches: Vec<(SystemTime, PathBuf)> = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_file() || is_symlink(&p) || !pred(&p) {
            continue;
        }
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        if let Some(th) = threshold
            && mtime < th
        {
            continue;
        }
        matches.push((mtime, p));
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0));
    matches.into_iter().map(|(_, p)| p).collect()
}

fn extract_codex_rollout_cwd(anchor_home: &Path, path: &Path) -> Option<String> {
    use std::io::{BufRead, BufReader};
    let f = crate::cage_fs::open_regular_file_under_anchor(anchor_home, path).ok()?;
    let reader = BufReader::new(f);
    for line in reader.lines().take(16).flatten() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if v.get("type").and_then(|x| x.as_str()) == Some("session_meta") {
            if let Some(cwd) = v
                .get("payload")
                .and_then(|p| p.get("cwd"))
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(cwd.to_string());
            }
        }
    }
    None
}

fn write_cage_rel_bytes(dst_anchor: &Path, rel_path: &Path, bytes: &[u8]) -> Result<()> {
    let mut comps: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    anyhow::anyhow!("non-UTF-8 path component in {}", rel_path.display())
                })?;
                comps.push(s.to_string());
            }
            _ => {
                anyhow::bail!(
                    "refusing non-normal destination relative path {}",
                    rel_path.display()
                );
            }
        }
    }
    let Some((filename, rel_dirs)) = comps.split_last() else {
        anyhow::bail!("empty relative path while writing into cage");
    };
    let dir_refs: Vec<&str> = rel_dirs.iter().map(String::as_str).collect();
    crate::cage_fs::write_or_replace_file_under_cage_dir(dst_anchor, &dir_refs, filename, bytes)?;
    Ok(())
}

fn copy_cage_file_anchored(
    src_anchor: &Path,
    src_path: &Path,
    dst_anchor: &Path,
    dst_rel: &Path,
) -> Result<()> {
    let bytes = crate::cage_fs::read_regular_file_under_anchor(
        src_anchor,
        src_path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    )?;
    write_cage_rel_bytes(dst_anchor, dst_rel, &bytes)
}

fn copy_dir_tree_anchored(src_anchor: &Path, src_root: &Path, dst_anchor: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(src_root)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if entry.file_type().is_symlink() {
            continue;
        }
        if entry.file_type().is_file() {
            let rel = p.strip_prefix(src_anchor)?;
            copy_cage_file_anchored(src_anchor, p, dst_anchor, rel)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::berth::LeaseCageProfile;
    use crate::cage_fs::prepare_account_cage_home;
    use tempfile::TempDir;

    fn cage_profile(tz: &str, cc: &str, locale: &str) -> LeaseCageProfile {
        LeaseCageProfile {
            cage_id: "cage-1".into(),
            gate_epoch: 1,
            timezone: tz.into(),
            country_code: cc.into(),
            locale: locale.into(),
            accept_language: "en-US,en;q=0.9".into(),
            asn_class: "residential_isp".into(),
            strict_mode: true,
        }
    }

    #[test]
    fn claude_active_goal_never_sends_slash_goal_resume_and_isolates_claude_json() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("proj");
        fs::create_dir_all(&ws).unwrap();
        let old_cage = prepare_account_cage_home(
            tmp.path(),
            Some(23),
            &cage_profile("Asia/Singapore", "SG", "en_SG.UTF-8"),
        )
        .unwrap();
        let new_cage = prepare_account_cage_home(
            tmp.path(),
            Some(24),
            &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
        )
        .unwrap();

        // Plant forbidden identity file in old cage (MUST NOT be migrated!)
        fs::write(
            old_cage.home_dir.join(".claude.json"),
            r#"{"userID":"old_secret_device_id"}"#,
        )
        .unwrap();

        let pdir = old_cage
            .home_dir
            .join(".claude")
            .join("projects")
            .join(project_dir_key(&ws));
        fs::create_dir_all(&pdir).unwrap();
        let sid = "11111111-2222-3333-4444-555555555555";
        let jpath = pdir.join(format!("{sid}.jsonl"));
        fs::write(
            &jpath,
            concat!(
                r#"{"type":"attachment","attachment":{"type":"goal_status","met":false,"condition":"all unit tests pass"}}"#,
                "\n",
                r#"{"type":"user","message":{"role":"user","content":"run tests"}}"#,
                "\n"
            ),
        )
        .unwrap();

        let detected = inspect_cage_session(
            "claude",
            &old_cage.home_dir,
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(detected.session_id.as_deref(), Some(sid));
        assert!(matches!(
            detected.state,
            SessionInterruptState::ActiveGoal { .. }
        ));

        let decision = decide_continuation("claude", &detected);
        assert!(decision.should_auto_continue);
        assert!(!decision.uses_slash_goal_resume);
        let prompt = decision.continuation_prompt.as_deref().unwrap();
        assert!(!prompt.starts_with("/goal resume"));
        assert!(prompt.contains("all unit tests pass"));

        let migrated_id = migrate_session_for_rebind("claude", &old_cage, &new_cage, &detected)
            .unwrap()
            .unwrap();
        assert_eq!(migrated_id, sid);
        assert!(
            new_cage
                .home_dir
                .join(".claude/projects")
                .join(project_dir_key(&ws))
                .join(format!("{sid}.jsonl"))
                .is_file()
        );
        assert!(!new_cage.home_dir.join(".claude.json").exists());

        let argv = build_rebind_argv(
            "claude",
            &[
                "-p".into(),
                "--allowedTools".into(),
                "Bash".into(),
                "--".into(),
                "orig".into(),
            ],
            Some(&migrated_id),
            &decision,
        );
        assert_eq!(argv[0], "-p");
        assert!(argv.contains(&"--allowedTools".to_string()));
        assert!(argv.contains(&"--resume".to_string()));
        assert!(argv.contains(&"--".to_string()));
        assert_eq!(argv.last().unwrap(), prompt);
    }

    #[test]
    fn claude_ask_user_question_withholds_auto_continue() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("proj");
        fs::create_dir_all(&ws).unwrap();
        let pdir = tmp
            .path()
            .join(".claude/projects")
            .join(project_dir_key(&ws));
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("abc.jsonl"),
            r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"tu1","name":"AskUserQuestion","input":{}}]}}"#,
        )
        .unwrap();

        let detected = inspect_cage_session(
            "claude",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(matches!(
            detected.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
        let dec = decide_continuation("claude", &detected);
        assert!(!dec.should_auto_continue);
        assert!(dec.continuation_prompt.is_none());
    }

    #[test]
    fn claude_mid_tool_loop_detects_tool_result() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("proj");
        fs::create_dir_all(&ws).unwrap();
        let pdir = tmp
            .path()
            .join(".claude/projects")
            .join(project_dir_key(&ws));
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("midtool.jsonl"),
            concat!(
                r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"tu1","name":"Bash","input":{"command":"ls"}}]}}"#,
                "\n",
                r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu1","content":"ok"}]}}"#,
                "\n",
                r#"{"type":"assistant","isApiErrorMessage":true,"message":{"role":"assistant","content":[{"type":"text","text":"API Error: 400 Berth Cage rebind is already in progress"}]}}"#,
                "\n",
                r#"{"type":"system","subtype":"api_error"}"#,
                "\n"
            ),
        )
        .unwrap();

        let detected = inspect_cage_session(
            "claude",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(
            detected.state,
            SessionInterruptState::MidToolLoop {
                tool_name: Some("Bash".into())
            }
        );
        let dec = decide_continuation("claude", &detected);
        assert!(dec.should_auto_continue);
        assert!(dec.continuation_prompt.unwrap().contains("`Bash`"));
    }

    #[test]
    fn codex_goal_migration_strips_other_threads_and_activates_only_target() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let old_cage = prepare_account_cage_home(
            tmp.path(),
            Some(23),
            &cage_profile("Asia/Singapore", "SG", "en_SG.UTF-8"),
        )
        .unwrap();
        let new_cage = prepare_account_cage_home(
            tmp.path(),
            Some(24),
            &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
        )
        .unwrap();

        // Forbidden Codex identity files (MUST NOT migrate!)
        fs::write(old_cage.home_dir.join(".codex/installation_id"), "old-uuid").unwrap();
        fs::write(old_cage.home_dir.join(".codex/auth.json"), "{}").unwrap();

        let tid = "01a21abb-0000-7000-8000-000000000001";
        let rdir = old_cage.home_dir.join(".codex/sessions/2026/11/27");
        fs::create_dir_all(&rdir).unwrap();
        let ws_json = serde_json::to_string(&ws.to_string_lossy()).unwrap();
        fs::write(
            rdir.join(format!("rollout-2026-11-27T10-00-00-{tid}.jsonl")),
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"ship feature\"}}]}}}}\n"
            ),
        )
        .unwrap();

        let gdb = old_cage.home_dir.join(".codex/goals_1.sqlite");
        let conn = Connection::open(&gdb).unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_goals (
                thread_id TEXT PRIMARY KEY NOT NULL,
                goal_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL,
                token_budget INTEGER,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                time_used_seconds INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE thread_goal_continuation_deferrals (
                thread_id TEXT PRIMARY KEY NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals VALUES (?1,'g1','Complete migration','usage_limited',NULL,10,5,1,2)",
            [tid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals VALUES ('other-thread','g2','Secret other account goal','active',NULL,0,0,1,2)",
            [],
        )
        .unwrap();
        drop(conn);

        let detected = inspect_cage_session(
            "codex",
            &old_cage.home_dir,
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(detected.session_id.as_deref(), Some(tid));
        assert!(matches!(
            detected.state,
            SessionInterruptState::ActiveGoal { .. }
        ));

        let dec = decide_continuation("codex", &detected);
        assert!(dec.should_auto_continue);
        assert!(!dec.uses_slash_goal_resume);

        migrate_session_for_rebind("codex", &old_cage, &new_cage, &detected).unwrap();
        assert!(!new_cage.home_dir.join(".codex/installation_id").exists());
        assert!(!new_cage.home_dir.join(".codex/auth.json").exists());

        let new_conn = Connection::open(new_cage.home_dir.join(".codex/goals_1.sqlite")).unwrap();
        let rows: Vec<(String, String)> = new_conn
            .prepare("SELECT thread_id, status FROM thread_goals")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(rows, vec![(tid.to_string(), "active".to_string())]);

        let argv = build_rebind_argv(
            "codex",
            &[
                "exec".into(),
                "--skip-git-repo-check".into(),
                "ship feature".into(),
            ],
            Some(tid),
            &dec,
        );
        assert_eq!(argv[0], "exec");
        assert_eq!(argv[1], "resume");
        assert!(argv.contains(&"--skip-git-repo-check".to_string()));
        assert!(argv.contains(&tid.to_string()));
    }

    #[test]
    fn codex_pre_launch_paused_goal_is_never_auto_unpaused() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let tid = "01a21abb-0000-7000-8000-000000000099";
        let rdir = tmp.path().join(".codex/sessions/2026/11/27");
        fs::create_dir_all(&rdir).unwrap();
        let ws_json = serde_json::to_string(&ws.to_string_lossy()).unwrap();
        fs::write(
            rdir.join(format!("rollout-2026-11-27T10-00-00-{tid}.jsonl")),
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n"
            ),
        )
        .unwrap();
        let gdb = tmp.path().join(".codex/goals_1.sqlite");
        let conn = Connection::open(&gdb).unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_goals (thread_id TEXT PRIMARY KEY, goal_id TEXT, objective TEXT, status TEXT, token_budget INTEGER, tokens_used INTEGER, time_used_seconds INTEGER, created_at_ms INTEGER, updated_at_ms INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals VALUES (?1,'g1','Obj','paused',NULL,0,0,1,2)",
            [tid],
        )
        .unwrap();
        drop(conn);

        let pre_paused = snapshot_codex_paused_goals(&tmp.path().join(".codex"));
        assert!(pre_paused.known && pre_paused.paused_or_blocked.contains(tid));

        let detected = inspect_cage_session("codex", tmp.path(), &ws, None, &pre_paused);
        assert!(matches!(
            detected.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
        assert!(!decide_continuation("codex", &detected).should_auto_continue);

        // R11 Additional P1: If pre-launch snapshot FAILED (corrupt/unreadable DB at launch time),
        // `snapshot_codex_paused_goals` returns `known == false` and a `paused` goal MUST NEVER
        // fall through to ActiveGoal / auto-activation!
        let corrupt_tmp = TempDir::new().unwrap();
        let corrupt_codex = corrupt_tmp.path().join(".codex");
        fs::create_dir_all(&corrupt_codex).unwrap();
        fs::write(corrupt_codex.join("goals_1.sqlite"), b"CORRUPT_HEADER").unwrap();
        let pre_unknown = snapshot_codex_paused_goals(&corrupt_codex);
        assert!(
            !pre_unknown.known,
            "corrupt pre-launch DB must produce known=false"
        );
        assert!(!pre_unknown.allows_auto_activation(tid));

        let det_unknown = inspect_cage_session("codex", tmp.path(), &ws, None, &pre_unknown);
        assert!(
            matches!(
                det_unknown.state,
                SessionInterruptState::HumanBlockedOrPaused { .. }
            ),
            "unknown pre-launch snapshot must prevent automatic activation of a paused goal"
        );
        assert!(!decide_continuation("codex", &det_unknown).should_auto_continue);

        // R11 P1 #2: Corrupt goals_1.sqlite during rebind inspection MUST fail closed as
        // HumanBlockedOrPaused (session_id=None), NEVER silently dropping to MidTaskInterrupted!
        let rdir_corrupt = corrupt_codex.join("sessions/2026/11/27");
        fs::create_dir_all(&rdir_corrupt).unwrap();
        fs::write(
            rdir_corrupt.join(format!("rollout-2026-11-27T10-00-00-{tid}.jsonl")),
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n"
            ),
        )
        .unwrap();
        let det_err = inspect_cage_session(
            "codex",
            corrupt_tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(
            det_err.session_id.is_none(),
            "corrupt goals_1.sqlite inspection must fail closed"
        );
        assert!(matches!(
            det_err.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // Symlinked `.codex` directory MUST return Err from stage_codex_sqlite_readonly (not Ok(None))!
        #[cfg(unix)]
        {
            let sym_tmp = TempDir::new().unwrap();
            let outside = sym_tmp.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, sym_tmp.path().join(".codex")).unwrap();
            assert!(
                stage_codex_sqlite_readonly(&sym_tmp.path().join(".codex")).is_err(),
                "symlinked .codex dir must propagate Err rather than masquerading as absent"
            );
        }
    }

    #[test]
    fn codex_rebind_stalled_blocked_goal_is_distinguished_from_model_or_prelaunch_block() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let tid = "01a21abb-0000-7000-8000-000000000088";
        let rdir = tmp.path().join(".codex/sessions/2026/11/27");
        fs::create_dir_all(&rdir).unwrap();
        let rpath = rdir.join(format!("rollout-2026-11-27T10-00-00-{tid}.jsonl"));

        let gdb = tmp.path().join(".codex/goals_1.sqlite");
        let conn = Connection::open(&gdb).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE thread_goals (thread_id TEXT PRIMARY KEY, goal_id TEXT, objective TEXT, status TEXT, token_budget INTEGER, tokens_used INTEGER, time_used_seconds INTEGER, created_at_ms INTEGER, updated_at_ms INTEGER);
             CREATE TABLE thread_goal_continuation_deferrals (thread_id TEXT PRIMARY KEY);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals VALUES (?1,'g1','Ship overnight','blocked',NULL,0,0,1,2)",
            [tid],
        )
        .unwrap();
        drop(conn);

        // Case 1: Codex itself stalled the active goal because of `cage_rebind_in_progress`.
        let ws_json = serde_json::to_string(&ws.to_string_lossy()).unwrap();
        fs::write(
            &rpath,
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n\
                 {{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_complete\",\"error\":{{\"message\":\"{{\\\"error\\\":{{\\\"code\\\":\\\"cage_rebind_in_progress\\\"}}}}\"}}}}}}\n"
            ),
        )
        .unwrap();
        let det_stalled = inspect_cage_session(
            "codex",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(matches!(
            det_stalled.state,
            SessionInterruptState::ActiveGoal {
                source: "codex:goals_1.sqlite (rebind-stalled)",
                ..
            }
        ));
        assert!(decide_continuation("codex", &det_stalled).should_auto_continue);

        // Case 2: Pre-launch already `blocked` -> MUST NOT auto-resume even if rebind error occurred!
        let pre_blocked = snapshot_codex_paused_goals(&tmp.path().join(".codex"));
        assert!(pre_blocked.known && pre_blocked.paused_or_blocked.contains(tid));
        let det_pre = inspect_cage_session("codex", tmp.path(), &ws, None, &pre_blocked);
        assert!(matches!(
            det_pre.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // Case 3: Model explicitly called `update_goal(status="blocked")` -> MUST NOT auto-resume!
        fs::write(
            &rpath,
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"function_call\",\"call_id\":\"c9\",\"name\":\"update_goal\",\"arguments\":\"{{\\\"status\\\":\\\"blocked\\\"}}\"}}}}\n\
                 {{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_complete\",\"error\":{{\"message\":\"cage_rebind_in_progress\"}}}}}}\n"
            ),
        )
        .unwrap();
        let det_model = inspect_cage_session(
            "codex",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(matches!(
            det_model.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
    }

    #[test]
    fn grok_active_goal_uses_slash_goal_resume_and_respects_plan_approval() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let sdir = tmp.path().join(".grok/sessions/ws/sess-g1");
        fs::create_dir_all(sdir.join("goal")).unwrap();
        fs::write(sdir.join("updates.jsonl"), "{}\n").unwrap();
        fs::write(
            sdir.join("goal/state.json"),
            r#"{"status":"infra_paused","objective":"Fix CI"}"#,
        )
        .unwrap();

        let detected = inspect_cage_session(
            "grok",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        let dec = decide_continuation("grok", &detected);
        assert!(dec.should_auto_continue);
        assert!(dec.uses_slash_goal_resume);
        assert_eq!(dec.continuation_prompt.as_deref(), Some("/goal resume"));

        let argv = build_rebind_argv("grok", &["-p".into(), "old".into()], Some("sess-g1"), &dec);
        assert_eq!(argv, vec!["--resume", "sess-g1", "-p", "/goal resume"]);

        // Now add pending plan approval -> MUST withhold auto-continue!
        fs::write(sdir.join("plan_mode.json"), r#"{"awaiting_approval":true}"#).unwrap();
        let blocked = inspect_cage_session(
            "grok",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(matches!(
            blocked.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
        assert!(!decide_continuation("grok", &blocked).should_auto_continue);
    }

    #[test]
    fn agy_active_goal_and_turn1_unpersisted_handled_cleanly() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        // Empty cage -> Turn1Unpersisted -> replay original args verbatim!
        let empty = inspect_cage_session(
            "agy",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(empty.state, SessionInterruptState::Turn1Unpersisted);
        let dec_empty = decide_continuation("agy", &empty);
        assert!(dec_empty.replay_original_args);
        assert_eq!(
            build_rebind_argv("agy", &["-p".into(), "first ask".into()], None, &dec_empty),
            vec!["-p", "first ask"]
        );

        // Active /goal in AGY transcript -> NEVER sends `/goal resume`, uses `-i` in interactive!
        let conv_dir = tmp.path().join(".gemini/antigravity-cli/conversations");
        let log_dir = tmp
            .path()
            .join(".gemini/antigravity-cli/brain/conv-1/.system_generated/logs");
        fs::create_dir_all(&conv_dir).unwrap();
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(conv_dir.join("conv-1.db"), b"sqlite-stub").unwrap();
        fs::write(
            log_dir.join("transcript.jsonl"),
            r#"{"source":"USER_EXPLICIT","content":"<USER_REQUEST>/goal ship release</USER_REQUEST>"}"#,
        )
        .unwrap();

        let detected = inspect_cage_session(
            "agy",
            tmp.path(),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(detected.session_id.as_deref(), Some("conv-1"));
        assert!(matches!(
            detected.state,
            SessionInterruptState::ActiveGoal { .. }
        ));
        let dec = decide_continuation("agy", &detected);
        assert!(dec.should_auto_continue);
        assert!(!dec.uses_slash_goal_resume);
        let argv_tui = build_rebind_argv(
            "agy",
            &["--model".into(), "gemini-3.1-pro".into()],
            Some("conv-1"),
            &dec,
        );
        assert_eq!(argv_tui[0], "--model");
        assert_eq!(argv_tui[2], "--resume");
        assert_eq!(argv_tui[3], "conv-1");
        assert_eq!(argv_tui[4], "-i");
    }

    #[test]
    fn concurrent_sessions_in_same_workspace_refuse_ambiguous_rebind_migration() {
        let tmp = TempDir::new().unwrap();
        let ws = PathBuf::from("/workspace");
        let now = SystemTime::now();

        // 1) Claude: two concurrent transcripts under `/workspace` -> refuse ambiguous migration!
        let claude_ws = tmp.path().join(".claude/projects/-workspace");
        fs::create_dir_all(&claude_ws).unwrap();
        fs::write(
            claude_ws.join("sess-1.jsonl"),
            r#"{"type":"user","message":{"content":"a"}}"#,
        )
        .unwrap();
        fs::write(
            claude_ws.join("sess-2.jsonl"),
            r#"{"type":"user","message":{"content":"b"}}"#,
        )
        .unwrap();
        let det_c = inspect_cage_session(
            "claude",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(det_c.session_id.is_none());
        assert!(matches!(
            det_c.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // 2) Codex: rollout missing `session_meta.payload.cwd` is rejected; two matching rollouts refused!
        let codex_dir = tmp.path().join(".codex/sessions/2026/11/28");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("rollout-no-cwd.jsonl"),
            r#"{"type":"event_msg","payload":{"type":"user_message","message":"hi"}}"#,
        )
        .unwrap();
        let det_nocwd = inspect_cage_session(
            "codex",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(det_nocwd.session_id.is_none());
        assert!(matches!(
            det_nocwd.state,
            SessionInterruptState::Turn1Unpersisted
        ));

        fs::write(
            codex_dir.join("rollout-a.jsonl"),
            r#"{"type":"session_meta","payload":{"id":"t1","cwd":"/workspace"}}"#,
        )
        .unwrap();
        fs::write(
            codex_dir.join("rollout-b.jsonl"),
            r#"{"type":"session_meta","payload":{"id":"t2","cwd":"/workspace"}}"#,
        )
        .unwrap();
        let det_ambig = inspect_cage_session(
            "codex",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(det_ambig.session_id.is_none());
        assert!(matches!(
            det_ambig.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // 3) AGY: two concurrent conversations -> refuse ambiguous migration!
        let conv_dir = tmp.path().join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&conv_dir).unwrap();
        fs::write(conv_dir.join("c1.db"), b"1").unwrap();
        fs::write(conv_dir.join("c2.db"), b"2").unwrap();
        let det_agy = inspect_cage_session(
            "agy",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(det_agy.session_id.is_none());
        assert!(matches!(
            det_agy.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // 4) Grok: two concurrent conversations modified in launch window -> refuse ambiguous migration!
        let grok_a = tmp.path().join(".grok/sessions/%2Fworkspace/grok-sess-a");
        let grok_b = tmp.path().join(".grok/sessions/%2Fworkspace/grok-sess-b");
        fs::create_dir_all(&grok_a).unwrap();
        fs::create_dir_all(&grok_b).unwrap();
        fs::write(grok_a.join("updates.jsonl"), "{}\n").unwrap();
        fs::write(grok_b.join("updates.jsonl"), "{}\n").unwrap();
        let det_grok = inspect_cage_session(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
        );
        assert!(det_grok.session_id.is_none());
        assert!(matches!(
            det_grok.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
    }

    #[test]
    fn grok_zero_own_updates_with_active_sibling_never_copies_sibling() {
        let tmp = TempDir::new().unwrap();
        let ws = PathBuf::from("/workspace");
        let now = SystemTime::now();

        // Case A: Pre-existing sibling updates in the shared cage while our brand-new launch
        // persisted ZERO updates -> excluded by pre_launch_session_ids -> Turn1Unpersisted!
        let sib_dir = tmp
            .path()
            .join(".grok/sessions/%2Fworkspace/grok-sibling-existing");
        fs::create_dir_all(&sib_dir).unwrap();
        fs::write(sib_dir.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
        fs::write(
            sib_dir.join("updates.jsonl"),
            "{\"msg\":\"sibling secret\"}\n",
        )
        .unwrap();
        let pre_ids = snapshot_grok_session_ids(tmp.path());
        assert!(pre_ids.contains("grok-sibling-existing"));

        let ev_existing = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: None,
            pre_launch_session_ids: pre_ids.clone(),
            pre_launch_scan_indeterminate: false,
            sibling_launch_overlapped: false,
        };
        let det_a = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_existing,
        );
        assert!(
            det_a.session_id.is_none(),
            "pre-existing active sibling must NEVER be selected"
        );
        assert_eq!(det_a.state, SessionInterruptState::Turn1Unpersisted);

        // Case B: Brand-new concurrent sibling starts AND COMPLETELY FINISHES (removing its lock!)
        // between our launch start and rebind inspection, leaving ONE new conversation while our
        // own interactive launch persisted ZERO updates -> monotonic epoch guard MUST still report
        // `sibling_overlapped() == true` and refuse automatic copy!
        let cage_root = TempDir::new().unwrap();
        let my_guard = CageActiveLaunchGuard::acquire(cage_root.path(), "grok").unwrap();
        assert!(!my_guard.sibling_overlapped());
        {
            let completed_sib_guard =
                CageActiveLaunchGuard::acquire(cage_root.path(), "grok").unwrap();
            assert!(completed_sib_guard.sibling_overlapped());
        } // sibling finishes and deletes its lock file here!
        assert!(
            my_guard.sibling_overlapped(),
            "completed sibling launch between start and inspection MUST trigger sibling_overlapped via monotonic epoch"
        );

        let new_sib = tmp
            .path()
            .join(".grok/sessions/%2Fworkspace/grok-sibling-new");
        fs::create_dir_all(&new_sib).unwrap();
        fs::write(new_sib.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
        // Even if the sibling's ASSISTANT reply mentions our prompt string as a substring,
        // strict structured user-message matching MUST NOT claim the sibling!
        fs::write(
            new_sib.join("updates.jsonl"),
            "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"text\":\"mentioning my unique prompt inside assistant output\"}}}}\n",
        )
        .unwrap();
        let ev_overlapped = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: None,
            pre_launch_session_ids: pre_ids.clone(),
            pre_launch_scan_indeterminate: false,
            sibling_launch_overlapped: my_guard.sibling_overlapped(),
        };
        let det_b = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_overlapped,
        );
        assert!(
            det_b.session_id.is_none(),
            "completed overlapping sibling must NEVER be copied"
        );
        assert!(matches!(
            det_b.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // Case C: Non-interactive launch with `-p "my unique prompt"` sees only sibling whose
        // assistant output mentions the prompt as a substring:
        // - With `sibling_launch_overlapped: true` and no explicit `--resume`, MUST fail closed
        //   as `HumanBlockedOrPaused` (neither copying sibling NOR replaying args!).
        // - Even with `sibling_launch_overlapped: false`, assistant substring MUST NOT match!
        let ev_prompt_mismatch = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: Some("my unique prompt".into()),
            pre_launch_session_ids: pre_ids.clone(),
            pre_launch_scan_indeterminate: false,
            sibling_launch_overlapped: true,
        };
        let det_c = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_prompt_mismatch,
        );
        assert!(
            det_c.session_id.is_none(),
            "overlapping sibling without --resume must fail closed even on zero matching candidates"
        );
        assert!(matches!(
            det_c.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
        let dec_c = decide_continuation("grok", &det_c);
        assert!(!dec_c.should_auto_continue && !dec_c.replay_original_args);

        let ev_prompt_substr_clean = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: Some("my unique prompt".into()),
            pre_launch_session_ids: pre_ids.clone(),
            pre_launch_scan_indeterminate: false,
            sibling_launch_overlapped: false,
        };
        let det_c2 = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_prompt_substr_clean,
        );
        assert!(
            det_c2.session_id.is_none(),
            "assistant substring mention must NEVER satisfy user prompt ownership"
        );
        assert_eq!(det_c2.state, SessionInterruptState::Turn1Unpersisted);

        // Case D: Explicit `--resume my-own-id` while only sibling updated -> NEVER copies sibling!
        let ev_resume = GrokLaunchEvidence {
            explicit_resume_id: Some("my-own-id".into()),
            expected_prompt: None,
            pre_launch_session_ids: pre_ids.clone(),
            pre_launch_scan_indeterminate: false,
            sibling_launch_overlapped: true,
        };
        let det_d = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_resume,
        );
        assert!(det_d.session_id.is_none());
        assert_eq!(det_d.state, SessionInterruptState::Turn1Unpersisted);

        // Case E: Own non-overlapping launch persists exact coalesced user_message_chunk matching
        // prompt -> selected cleanly when `sibling_launch_overlapped == false`!
        let own_dir = tmp.path().join(".grok/sessions/%2Fworkspace/grok-own-sess");
        fs::create_dir_all(&own_dir).unwrap();
        fs::write(own_dir.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
        fs::write(
            own_dir.join("updates.jsonl"),
            concat!(
                "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"text\":\"my unique \"}}}}\n",
                "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"text\":\"prompt\"}}}}\n"
            ),
        )
        .unwrap();
        let ev_prompt_clean = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: Some("my unique prompt".into()),
            pre_launch_session_ids: pre_ids.clone(),
            pre_launch_scan_indeterminate: false,
            sibling_launch_overlapped: false,
        };
        let det_e = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_prompt_clean,
        );
        assert_eq!(det_e.session_id.as_deref(), Some("grok-own-sess"));

        // Case F (R12 P1 #4): Even when prompt matches EXACTLY, an overlapping sibling launch
        // WITHOUT explicit `--resume <id>` MUST STILL fail closed (two concurrent launches can
        // share the same prompt text and must NEVER cross-copy each other's conversation)!
        let det_f = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &PreLaunchCodexGoals::known_empty(),
            &ev_prompt_mismatch,
        );
        assert!(
            det_f.session_id.is_none(),
            "overlapping sibling launch without explicit --resume MUST fail closed even on identical prompt"
        );
        assert!(matches!(
            det_f.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));

        // Case G (R12 P1 #4): Sibling starting DURING inspection triggers post-inspect guard!
        let mut det_post = det_e.clone();
        enforce_grok_post_inspect_guard("grok", &mut det_post, &ev_prompt_clean, true);
        assert!(det_post.session_id.is_none());
        assert!(det_post.session_path.is_none());
        assert!(matches!(
            det_post.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_codex_rebinds_and_live_destination_wal_writer_all_survive() {
        let tmp = TempDir::new().unwrap();
        let old1 = tmp.path().join("old1/.codex");
        let old2 = tmp.path().join("old2/.codex");
        let dst = tmp.path().join("dst/.codex");
        fs::create_dir_all(&old1).unwrap();
        fs::create_dir_all(&old2).unwrap();
        fs::create_dir_all(&dst).unwrap();

        let seed_db = |dir: &Path, tid: &str, gid: &str, obj: &str| {
            let conn = Connection::open(dir.join("goals_1.sqlite")).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE thread_goals (
                    thread_id TEXT PRIMARY KEY NOT NULL,
                    goal_id TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','paused','blocked','usage_limited','budget_limited','complete')),
                    token_budget INTEGER,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    time_used_seconds INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE thread_goal_continuation_deferrals (
                    thread_id TEXT PRIMARY KEY NOT NULL REFERENCES thread_goals(thread_id) ON DELETE CASCADE
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO thread_goals VALUES (?1, ?2, ?3, 'usage_limited', NULL, 1, 2, 3, 4)",
                rusqlite::params![tid, gid, obj],
            )
            .unwrap();
        };
        seed_db(&old1, "thread-rebind-1", "g1", "Goal 1");
        seed_db(&old2, "thread-rebind-2", "g2", "Goal 2");
        seed_db(&dst, "thread-preexisting", "g0", "Existing Goal");

        // Keep a LIVE WAL connection open on destination simulating a running Codex process!
        let live_writer = Connection::open(dst.join("goals_1.sqlite")).unwrap();
        live_writer
            .execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;")
            .unwrap();

        let o1 = old1.clone();
        let o2 = old2.clone();
        let d1 = dst.clone();
        let d2 = dst.clone();
        let h1 = std::thread::spawn(move || {
            migrate_codex_goal_row(&o1, &d1, "thread-rebind-1", true, true, None)
        });
        let h2 = std::thread::spawn(move || {
            migrate_codex_goal_row(&o2, &d2, "thread-rebind-2", true, true, None)
        });

        // Concurrently commit an unrelated goal row through the ALREADY-OPEN destination connection!
        live_writer
            .execute(
                "INSERT INTO thread_goals VALUES ('thread-live-concurrent', 'g-live', 'Live Goal', 'active', NULL, 0, 0, 10, 20)",
                [],
            )
            .unwrap();

        h1.join().unwrap().unwrap();
        h2.join().unwrap().unwrap();
        drop(live_writer);

        let verify = Connection::open(dst.join("goals_1.sqlite")).unwrap();
        let mut ids: Vec<String> = verify
            .prepare("SELECT thread_id FROM thread_goals ORDER BY thread_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            vec![
                "thread-live-concurrent",
                "thread-preexisting",
                "thread-rebind-1",
                "thread-rebind-2",
            ],
            "both migrated goals and the unrelated concurrent destination commit must all survive"
        );

        // Fresh destination (first publication via atomic linkat) must publish complete DB!
        let fresh_dst = tmp.path().join("fresh-dst/.codex");
        fs::create_dir_all(&fresh_dst).unwrap();
        migrate_codex_goal_row(&old1, &fresh_dst, "thread-rebind-1", true, true, None).unwrap();
        let verify_fresh = Connection::open(fresh_dst.join("goals_1.sqlite")).unwrap();
        let st_fresh: String = verify_fresh
            .query_row(
                "SELECT status FROM thread_goals WHERE thread_id = 'thread-rebind-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(st_fresh, "active");

        // Corrupt source `goals_1.sqlite` MUST return Err (NEVER silently report Ok)!
        let corrupt_src = tmp.path().join("corrupt-src/.codex");
        fs::create_dir_all(&corrupt_src).unwrap();
        fs::write(corrupt_src.join("goals_1.sqlite"), b"NOT A SQLITE DATABASE").unwrap();
        assert!(
            migrate_codex_goal_row(
                &corrupt_src,
                &fresh_dst,
                "thread-rebind-1",
                true,
                false,
                None
            )
            .is_err(),
            "corrupt source goals_1.sqlite must fail loudly rather than silently dropping goal"
        );

        // Missing expected active goal row MUST return Err!
        assert!(
            migrate_codex_goal_row(&old1, &fresh_dst, "thread-missing-active", true, true, None)
                .is_err(),
            "missing expected active goal row must fail rather than reporting successful handoff"
        );

        // Symlinked destination goals_1.sqlite-wal MUST fail closed!
        let sym_dst = tmp.path().join("sym-dst/.codex");
        fs::create_dir_all(&sym_dst).unwrap();
        seed_db(&sym_dst, "t0", "g0", "Seed");
        let outside = tmp.path().join("outside-secret");
        fs::write(&outside, b"SECRET").unwrap();
        let _ = fs::remove_file(sym_dst.join("goals_1.sqlite-wal"));
        std::os::unix::fs::symlink(&outside, sym_dst.join("goals_1.sqlite-wal")).unwrap();
        assert!(
            migrate_codex_goal_row(&old1, &sym_dst, "thread-rebind-1", true, true, None).is_err(),
            "symlinked destination goals_1.sqlite-wal must fail closed"
        );

        // R11 P1 #2: Hot DELETE-mode rollback journal (`goals_1.sqlite-journal`) MUST be staged
        // and rolled back in the private copy so uncommitted DELETE-mode rows are NEVER imported!
        let del_src = tmp.path().join("del-journal-src/.codex");
        fs::create_dir_all(&del_src).unwrap();
        let del_db_path = del_src.join("goals_1.sqlite");
        {
            let conn = Connection::open(&del_db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA page_size = 1024;
                 PRAGMA cache_size = 1;
                 CREATE TABLE thread_goals (
                    thread_id TEXT PRIMARY KEY NOT NULL,
                    goal_id TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    status TEXT NOT NULL,
                    token_budget INTEGER,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    time_used_seconds INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE padding (id INTEGER PRIMARY KEY, blob TEXT);
                 INSERT INTO thread_goals VALUES ('t-committed', 'g-c', 'Committed Goal', 'active', NULL, 0, 0, 1, 2);",
            )
            .unwrap();
            // Start an UNCOMMITTED transaction that spills dirty pages into main DB + hot rollback journal!
            conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
            conn.execute(
                "INSERT INTO thread_goals VALUES ('t-uncommitted', 'g-u', 'Uncommitted Goal', 'active', NULL, 0, 0, 1, 2)",
                [],
            )
            .unwrap();
            let big = "X".repeat(2048);
            for i in 0..40 {
                conn.execute(
                    "INSERT INTO padding VALUES (?1, ?2)",
                    rusqlite::params![i, &big],
                )
                .unwrap();
            }
            assert!(
                del_src.join("goals_1.sqlite-journal").is_file(),
                "expected SQLite DELETE-mode hot rollback journal on disk"
            );
            // Snapshot while hot journal is present and transaction is uncommitted!
            let (_staged_tmp, staged_conn) =
                stage_codex_sqlite_readonly(&del_src).unwrap().unwrap();
            let staged_tids: Vec<String> = staged_conn
                .prepare("SELECT thread_id FROM thread_goals ORDER BY thread_id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .flatten()
                .collect();
            assert_eq!(
                staged_tids,
                vec!["t-committed"],
                "hot rollback journal MUST roll back uncommitted DELETE-mode rows in staged snapshot"
            );
            let _ = conn.execute_batch("ROLLBACK;");
        }

        // R12 P1 #2: A hostile cage-supplied `goals_1.sqlite-journal` carrying a SQLite
        // super-journal trailer pointing to a host canary file MUST be rejected BEFORE SQLite
        // ever opens the staged DB, leaving the host canary file 100% untouched!
        {
            let super_src = tmp.path().join("super-journal-src/.codex");
            fs::create_dir_all(&super_src).unwrap();
            seed_db(&super_src, "t-super", "g-super", "Super Test");
            // Switch to DELETE mode so rollback journal would normally be consulted.
            {
                let c = Connection::open(super_src.join("goals_1.sqlite")).unwrap();
                c.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
            }
            let host_canary = tmp.path().join("host-canary-must-survive.txt");
            // Content with empty journal list would cause SQLite's `pager_delsuper` to DELETE host_canary!
            fs::write(&host_canary, b"\0\0\0\0").unwrap();
            let canary_bytes = host_canary.to_string_lossy().as_bytes().to_vec();
            let cksum: u32 = canary_bytes.iter().map(|&b| u32::from(b)).sum();
            let mut evil_journal = vec![0u8; 512];
            evil_journal[..8].copy_from_slice(&SQLITE_JOURNAL_MAGIC);
            evil_journal.extend_from_slice(&canary_bytes);
            evil_journal.extend_from_slice(&(canary_bytes.len() as u32).to_be_bytes());
            evil_journal.extend_from_slice(&cksum.to_be_bytes());
            evil_journal.extend_from_slice(&SQLITE_JOURNAL_MAGIC);
            fs::write(super_src.join("goals_1.sqlite-journal"), &evil_journal).unwrap();

            assert!(
                stage_codex_sqlite_readonly(&super_src).is_err(),
                "rollback journal carrying SQLite super-journal trailer MUST fail closed"
            );
            assert!(
                host_canary.is_file(),
                "host canary file referenced by super-journal trailer MUST remain untouched"
            );
            assert_eq!(
                fs::read(&host_canary).unwrap(),
                b"\0\0\0\0",
                "host canary file contents MUST remain byte-for-byte identical"
            );

            // R13 Additional P1: Destination rollback journal carrying a SQLite super-journal
            // trailer MUST ALSO be rejected BEFORE opening SQLite read-write!
            let super_dst = tmp.path().join("super-journal-dst/.codex");
            fs::create_dir_all(&super_dst).unwrap();
            seed_db(&super_dst, "t-dst", "g-dst", "Dst Seed");
            {
                let c = Connection::open(super_dst.join("goals_1.sqlite")).unwrap();
                c.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
            }
            fs::write(super_dst.join("goals_1.sqlite-journal"), &evil_journal).unwrap();
            assert!(
                migrate_codex_goal_row(&old1, &super_dst, "thread-rebind-1", true, true, None)
                    .is_err(),
                "destination rollback journal with super-journal trailer MUST fail closed"
            );
            assert!(host_canary.is_file());
            assert_eq!(fs::read(&host_canary).unwrap(), b"\0\0\0\0");
        }

        // R12 Additional P1: Intervening pause, completion, or goal replacement between
        // inspection and migration MUST NOT be overwritten to `active` and MUST withhold
        // automatic continuation!
        {
            let cage_tmp = TempDir::new().unwrap();
            let ws = cage_tmp.path().join("ws");
            fs::create_dir_all(&ws).unwrap();
            let old_home = prepare_account_cage_home(
                cage_tmp.path(),
                Some(31),
                &cage_profile("Asia/Singapore", "SG", "en_SG.UTF-8"),
            )
            .unwrap();
            let tid = "01a21abb-0000-7000-8000-0000000000r12";
            let rdir = old_home.home_dir.join(".codex/sessions/2026/11/29");
            fs::create_dir_all(&rdir).unwrap();
            let ws_json = serde_json::to_string(&ws.to_string_lossy()).unwrap();
            fs::write(
                rdir.join(format!("rollout-2026-11-29T01-00-00-{tid}.jsonl")),
                format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n"),
            )
            .unwrap();
            seed_db(
                &old_home.home_dir.join(".codex"),
                tid,
                "g-orig",
                "Orig Goal",
            );

            for (idx_case, (case_name, sql, expected_migrated_status)) in [
                (
                    "intervening_pause",
                    "UPDATE thread_goals SET status = 'paused', updated_at_ms = 50 WHERE thread_id = ?1",
                    "paused",
                ),
                (
                    "intervening_complete",
                    "UPDATE thread_goals SET status = 'complete', updated_at_ms = 60 WHERE thread_id = ?1",
                    "complete",
                ),
                (
                    "intervening_replacement",
                    "UPDATE thread_goals SET goal_id = 'g-replaced', status = 'blocked', updated_at_ms = 70 WHERE thread_id = ?1",
                    "blocked",
                ),
            ]
            .into_iter()
            .enumerate()
            {
                // Reset source row to initial usage_limited before inspecting.
                {
                    let c = Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                    c.execute(
                        "UPDATE thread_goals SET goal_id = 'g-orig', status = 'usage_limited', updated_at_ms = 4 WHERE thread_id = ?1",
                        [tid],
                    )
                    .unwrap();
                }
                let mut det = inspect_cage_session(
                    "codex",
                    &old_home.home_dir,
                    &ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                );
                assert!(matches!(det.state, SessionInterruptState::ActiveGoal { .. }));

                // Mutate source row BETWEEN inspection and migration!
                {
                    let c = Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                    c.execute(sql, [tid]).unwrap();
                }

                let dst_case = prepare_account_cage_home(
                    cage_tmp.path(),
                    Some(40 + idx_case as i64),
                    &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
                )
                .unwrap();
                let migrated_sid = migrate_session_for_rebind_checked(
                    "codex",
                    &old_home,
                    &dst_case,
                    &mut det,
                )
                .unwrap();
                assert_eq!(migrated_sid.as_deref(), Some(tid));
                assert!(
                    matches!(det.state, SessionInterruptState::HumanBlockedOrPaused { .. }),
                    "{case_name}: changed goal row must downgrade detected.state to HumanBlockedOrPaused"
                );
                assert!(
                    !decide_continuation("codex", &det).should_auto_continue,
                    "{case_name}: auto-continue must be withheld"
                );
                let dst_conn = Connection::open(dst_case.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                let migrated_st: String = dst_conn
                    .query_row(
                        "SELECT status FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    migrated_st, expected_migrated_status,
                    "{case_name}: migrated goal status must NOT be overwritten to active"
                );
            }

            // R13 Additional P1 (Atomic destination CAS):
            // 1) Post-snapshot mutation committed directly into the SAME-CAGE DB before
            //    `upsert_goal_row_on_conn` executes MUST NOT be overwritten to `active`!
            {
                let c = Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                c.execute(
                    "UPDATE thread_goals SET goal_id = 'g-orig', status = 'paused', updated_at_ms = 99 WHERE thread_id = ?1",
                    [tid],
                )
                .unwrap();
                let stale_payload = PinnedCodexGoalMergePayload {
                    thread_id: tid.to_string(),
                    goal_id: "g-orig".into(),
                    objective: "Orig Goal".into(),
                    target_status: "active".into(),
                    token_budget: None,
                    tokens_used: 1,
                    time_used: 2,
                    created_ms: 3,
                    updated_ms: 4,
                    activate: true,
                    expected_goal_id: Some("g-orig".into()),
                    expected_status: Some("usage_limited".into()),
                    expected_updated_at_ms: Some(4),
                    expected_full_row: None,
                    require_existing_row: true,
                    preserve_any_existing_row: false,
                    macos_lock_dirs: Vec::new(),
                    verify_source_goal_id: None,
                    verify_source_status: None,
                    verify_source_updated_at_ms: None,
                    output_path: None,
                    macos_source_codex_dir: None,
                };
                let withheld = upsert_goal_row_on_conn(&c, &stale_payload).unwrap();
                assert!(
                    withheld.is_some(),
                    "atomic destination CAS must detect post-snapshot pause and withhold activation"
                );
                let live_st: String = c
                    .query_row(
                        "SELECT status FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    live_st, "paused",
                    "post-snapshot paused goal must NOT be overwritten"
                );

                // R14 P1 regression: Same-cage row CLEARED after snapshot (`QueryReturnedNoRows`)
                // with `require_existing_row: true` MUST NOT be re-inserted as active!
                c.execute("DELETE FROM thread_goals WHERE thread_id = ?1", [tid])
                    .unwrap();
                let withheld_cleared = upsert_goal_row_on_conn(&c, &stale_payload).unwrap();
                assert!(
                    withheld_cleared.is_some(),
                    "same-cage cleared goal must withhold activation instead of recreating row"
                );
                let count_after: i64 = c
                    .query_row(
                        "SELECT COUNT(*) FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    count_after, 0,
                    "cleared same-cage goal MUST NOT be recreated as active"
                );
                // Re-seed for following cross-cage test
                c.execute(
                    "INSERT INTO thread_goals VALUES (?1, 'g-orig', 'Orig Goal', 'usage_limited', NULL, 1, 2, 3, 4)",
                    [tid],
                )
                .unwrap();
            }

            // R14 P1 regression: Cross-cage migration when source goal was CLEARED after
            // inspection MUST withhold auto-continue and NOT publish an empty-dest active goal!
            {
                let mut det_cleared_src = inspect_cage_session(
                    "codex",
                    &old_home.home_dir,
                    &ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                );
                assert!(matches!(
                    det_cleared_src.state,
                    SessionInterruptState::ActiveGoal { .. }
                ));
                {
                    let c =
                        Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                    c.execute("DELETE FROM thread_goals WHERE thread_id = ?1", [tid])
                        .unwrap();
                }
                let dst_empty = prepare_account_cage_home(
                    cage_tmp.path(),
                    Some(92),
                    &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
                )
                .unwrap();
                migrate_session_for_rebind_checked(
                    "codex",
                    &old_home,
                    &dst_empty,
                    &mut det_cleared_src,
                )
                .unwrap();
                assert!(
                    matches!(
                        det_cleared_src.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "cleared source goal must downgrade cross-cage detected.state to HumanBlockedOrPaused"
                );
                assert!(!decide_continuation("codex", &det_cleared_src).should_auto_continue);
                assert!(
                    !dst_empty.home_dir.join(".codex/goals_1.sqlite").exists(),
                    "cleared source goal MUST NOT publish goals_1.sqlite into empty destination"
                );
                // Re-seed source row for following test
                let c = Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                c.execute(
                    "INSERT INTO thread_goals VALUES (?1, 'g-orig', 'Orig Goal', 'usage_limited', NULL, 1, 2, 3, 4)",
                    [tid],
                )
                .unwrap();
            }

            // R14 P1 regressions: Grok post-inspect overlap on Turn1Unpersisted (session_id=None)
            // AND indeterminate pre-launch scan / unreadable lock dir MUST fail CLOSED!
            {
                let mut det_turn1 = DetectedCageSession {
                    agent: "grok".into(),
                    session_id: None,
                    session_path: None,
                    state: SessionInterruptState::Turn1Unpersisted,
                };
                enforce_grok_post_inspect_guard(
                    "grok",
                    &mut det_turn1,
                    &GrokLaunchEvidence::default(),
                    true,
                );
                assert!(
                    matches!(
                        det_turn1.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "post-inspection overlap MUST block Turn1Unpersisted replay even when session_id is None"
                );
                assert!(!decide_continuation("grok", &det_turn1).replay_original_args);

                let indet_ev = GrokLaunchEvidence {
                    pre_launch_scan_indeterminate: true,
                    ..GrokLaunchEvidence::default()
                };
                let det_indet = inspect_cage_session_with_evidence(
                    "grok",
                    &old_home.home_dir,
                    &ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                    &indet_ev,
                );
                assert!(
                    matches!(
                        det_indet.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "indeterminate pre-launch Grok scan must fail closed to HumanBlockedOrPaused"
                );
                assert!(!decide_continuation("grok", &det_indet).replay_original_args);

                let missing_lock_dir = cage_tmp.path().join("nonexistent-lock-dir");
                assert!(
                    has_other_active_launch_lock(
                        &missing_lock_dir,
                        "grok-",
                        &missing_lock_dir.join("grok-self.lock"),
                    ),
                    "unreadable lock dir must fail closed as overlapped"
                );
            }

            // 2) Cross-cage migration into a destination DB that ALREADY contains a newer
            //    `paused` row for `tid` MUST preserve destination's newer row and withhold auto-continue!
            {
                {
                    let c =
                        Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                    c.execute(
                        "UPDATE thread_goals SET goal_id = 'g-orig', status = 'usage_limited', updated_at_ms = 4 WHERE thread_id = ?1",
                        [tid],
                    )
                    .unwrap();
                }
                let mut det_cross = inspect_cage_session(
                    "codex",
                    &old_home.home_dir,
                    &ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                );
                assert!(matches!(
                    det_cross.state,
                    SessionInterruptState::ActiveGoal { .. }
                ));
                let dst_existing = prepare_account_cage_home(
                    cage_tmp.path(),
                    Some(91),
                    &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
                )
                .unwrap();
                seed_db(
                    &dst_existing.home_dir.join(".codex"),
                    tid,
                    "g-orig",
                    "Newer Dst",
                );
                {
                    let c = Connection::open(dst_existing.home_dir.join(".codex/goals_1.sqlite"))
                        .unwrap();
                    c.execute(
                        "UPDATE thread_goals SET status = 'paused', updated_at_ms = 500 WHERE thread_id = ?1",
                        [tid],
                    )
                    .unwrap();
                }
                migrate_session_for_rebind_checked(
                    "codex",
                    &old_home,
                    &dst_existing,
                    &mut det_cross,
                )
                .unwrap();
                assert!(
                    matches!(
                        det_cross.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "existing newer destination row must downgrade detected.state to HumanBlockedOrPaused"
                );
                assert!(!decide_continuation("codex", &det_cross).should_auto_continue);
                let dc =
                    Connection::open(dst_existing.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                let dst_st: String = dc
                    .query_row(
                        "SELECT status FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    dst_st, "paused",
                    "newer destination paused row must be preserved"
                );
            }

            // R16 P1 regressions:
            // 1) Grok malformed/truncated JSONL during prompt ownership check MUST fail closed
            //    to HumanBlockedOrPaused (session_id=None), NEVER Turn1Unpersisted replay!
            // 2) Grok malformed/truncated JSONL OR unreadable updates.jsonl during state
            //    inspection MUST fail closed to HumanBlockedOrPaused (NEVER MidTaskInterrupted)!
            {
                let grok_tmp = TempDir::new().unwrap();
                let grok_ws = PathBuf::from("/workspace");
                let torn_dir = grok_tmp
                    .path()
                    .join(".grok/sessions/%2Fworkspace/grok-torn-prompt");
                fs::create_dir_all(&torn_dir).unwrap();
                fs::write(torn_dir.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
                fs::write(
                    torn_dir.join("updates.jsonl"),
                    "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"text\":\"truncated...\n",
                )
                .unwrap();
                let ev_prompt = GrokLaunchEvidence {
                    explicit_resume_id: None,
                    expected_prompt: Some("my prompt".into()),
                    pre_launch_session_ids: BTreeSet::new(),
                    pre_launch_scan_indeterminate: false,
                    sibling_launch_overlapped: false,
                };
                let det_torn_prompt = inspect_cage_session_with_evidence(
                    "grok",
                    grok_tmp.path(),
                    &grok_ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                    &ev_prompt,
                );
                assert!(det_torn_prompt.session_id.is_none());
                assert!(
                    matches!(
                        det_torn_prompt.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "malformed/truncated Grok prompt record must fail closed instead of Turn1Unpersisted replay"
                );
                assert!(!decide_continuation("grok", &det_torn_prompt).replay_original_args);

                // Selected session with malformed JSONL record during state inspection -> HumanBlockedOrPaused!
                let ev_no_prompt = GrokLaunchEvidence::default();
                let det_torn_state = inspect_cage_session_with_evidence(
                    "grok",
                    grok_tmp.path(),
                    &grok_ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                    &ev_no_prompt,
                );
                assert!(
                    matches!(
                        det_torn_state.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "malformed/truncated Grok updates.jsonl during state inspection must withhold auto-continue"
                );
                assert!(!decide_continuation("grok", &det_torn_state).should_auto_continue);
            }

            // 3) Replacement fidelity (ON CONFLICT updates created_at_ms + all 8 fields) AND
            //    conditional deletion returns withheld when destination diverged!
            {
                let c = Connection::open(old_home.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                c.execute(
                    "UPDATE thread_goals SET goal_id = 'g-old', objective = 'Old Obj', status = 'paused', token_budget = 100, tokens_used = 10, time_used_seconds = 5, created_at_ms = 111, updated_at_ms = 222 WHERE thread_id = ?1",
                    [tid],
                )
                .unwrap();
                let replace_payload = PinnedCodexGoalMergePayload {
                    thread_id: tid.to_string(),
                    goal_id: "g-new".into(),
                    objective: "New Replacement Obj".into(),
                    target_status: "paused".into(),
                    token_budget: Some(500),
                    tokens_used: 42,
                    time_used: 19,
                    created_ms: 999,
                    updated_ms: 1000,
                    activate: false,
                    expected_goal_id: None,
                    expected_status: None,
                    expected_updated_at_ms: None,
                    expected_full_row: None,
                    require_existing_row: false,
                    preserve_any_existing_row: false,
                    macos_lock_dirs: Vec::new(),
                    verify_source_goal_id: None,
                    verify_source_status: None,
                    verify_source_updated_at_ms: None,
                    output_path: None,
                    macos_source_codex_dir: None,
                };
                assert!(
                    upsert_goal_row_on_conn(&c, &replace_payload)
                        .unwrap()
                        .is_none()
                );
                let (gid, obj, st, tb, tu, ts, cr, up): (String, String, String, Option<i64>, i64, i64, i64, i64) = c
                    .query_row(
                        "SELECT goal_id, objective, status, token_budget, tokens_used, time_used_seconds, created_at_ms, updated_at_ms FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
                    )
                    .unwrap();
                assert_eq!(
                    (gid.as_str(), obj.as_str(), st.as_str(), tb, tu, ts, cr, up),
                    (
                        "g-new",
                        "New Replacement Obj",
                        "paused",
                        Some(500),
                        42,
                        19,
                        999,
                        1000
                    ),
                    "ON CONFLICT replacement MUST update created_at_ms and all 8 goal fields"
                );

                // Conditional deletion with mismatched expected rev MUST withhold and preserve row!
                let mut bad_del = replace_payload.clone();
                bad_del.target_status = PINNED_MERGE_DELETE_SENTINEL.into();
                bad_del.expected_goal_id = Some("g-old".into());
                bad_del.expected_status = Some("paused".into());
                bad_del.expected_updated_at_ms = Some(222);
                let del_withheld = upsert_goal_row_on_conn(&c, &bad_del).unwrap();
                assert!(
                    del_withheld.is_some(),
                    "diverged conditional deletion MUST return withheld"
                );
                let still_exists: i64 = c
                    .query_row(
                        "SELECT COUNT(*) FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(still_exists, 1);

                // Active replacement between inspection and cross-cage migration MUST be clamped
                // to `paused` (NEVER published active!) with all 8 replacement fields intact!
                c.execute(
                    "UPDATE thread_goals SET goal_id = 'g-orig', objective = 'Orig', status = 'usage_limited', created_at_ms = 3, updated_at_ms = 4 WHERE thread_id = ?1",
                    [tid],
                )
                .unwrap();
                let mut det_rep_active = inspect_cage_session(
                    "codex",
                    &old_home.home_dir,
                    &ws,
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                );
                c.execute(
                    "UPDATE thread_goals SET goal_id = 'g-rep-active', objective = 'Replaced Active', status = 'active', created_at_ms = 777, updated_at_ms = 888 WHERE thread_id = ?1",
                    [tid],
                )
                .unwrap();
                drop(c);
                let dst_rep = prepare_account_cage_home(
                    cage_tmp.path(),
                    Some(93),
                    &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
                )
                .unwrap();
                migrate_session_for_rebind_checked(
                    "codex",
                    &old_home,
                    &dst_rep,
                    &mut det_rep_active,
                )
                .unwrap();
                assert!(matches!(
                    det_rep_active.state,
                    SessionInterruptState::HumanBlockedOrPaused { .. }
                ));
                let rc = Connection::open(dst_rep.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                let (rgid, rst, rcr): (String, String, i64) = rc
                    .query_row(
                        "SELECT goal_id, status, created_at_ms FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .unwrap();
                assert_eq!(
                    (rgid.as_str(), rst.as_str(), rcr),
                    ("g-rep-active", "paused", 777),
                    "intervening active replacement MUST be published paused (never active) with replacement created_at_ms"
                );

                // R17 P1 regressions:
                // 1) Grok active `goal/state.json` MUST NOT bypass malformed `updates.jsonl`
                //    validation (e.g. matching prompt followed by torn approval/tool record)!
                let grok_goal_tmp = TempDir::new().unwrap();
                let grok_goal_dir = grok_goal_tmp
                    .path()
                    .join(".grok/sessions/%2Fworkspace/grok-active-goal-torn");
                fs::create_dir_all(grok_goal_dir.join("goal")).unwrap();
                fs::write(
                    grok_goal_dir.join("summary.json"),
                    r#"{"cwd":"/workspace"}"#,
                )
                .unwrap();
                fs::write(
                    grok_goal_dir.join("goal/state.json"),
                    r#"{"status":"active","objective":"Run task"}"#,
                )
                .unwrap();
                fs::write(
                    grok_goal_dir.join("updates.jsonl"),
                    "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"text\":\"exact prompt\"}}}}\n{\"truncated_approval\":\n",
                )
                .unwrap();
                let ev_goal = GrokLaunchEvidence {
                    explicit_resume_id: None,
                    expected_prompt: Some("exact prompt".into()),
                    pre_launch_session_ids: BTreeSet::new(),
                    pre_launch_scan_indeterminate: false,
                    sibling_launch_overlapped: false,
                };
                let det_goal_torn = inspect_cage_session_with_evidence(
                    "grok",
                    grok_goal_tmp.path(),
                    &PathBuf::from("/workspace"),
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                    &ev_goal,
                );
                assert!(
                    matches!(
                        det_goal_torn.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "active goal/state.json MUST NOT bypass malformed updates.jsonl transcript validation"
                );
                assert!(!decide_continuation("grok", &det_goal_torn).should_auto_continue);

                // 2) CAS-guarded repair MUST NOT resurrect a cleared destination row OR overwrite
                //    an independent destination decision (even with an earlier timestamp!), AND
                //    conditional deletion on an already-absent row reports withheld (not removed)!
                let cas_dst =
                    Connection::open(dst_rep.home_dir.join(".codex/goals_1.sqlite")).unwrap();
                cas_dst
                    .execute(
                        "UPDATE thread_goals SET goal_id = 'g-indep', status = 'complete', updated_at_ms = 50 WHERE thread_id = ?1",
                        [tid],
                    )
                    .unwrap();
                let repair_cas = PinnedCodexGoalMergePayload {
                    thread_id: tid.to_string(),
                    goal_id: "g-src-rep".into(),
                    objective: "Source replacement".into(),
                    target_status: "paused".into(),
                    token_budget: None,
                    tokens_used: 0,
                    time_used: 0,
                    created_ms: 100,
                    updated_ms: 900, // newer than independent dst's 50!
                    activate: false,
                    expected_goal_id: Some("g-orig".into()),
                    expected_status: Some("active".into()),
                    expected_updated_at_ms: Some(4),
                    expected_full_row: None,
                    require_existing_row: true,
                    preserve_any_existing_row: false,
                    macos_lock_dirs: Vec::new(),
                    verify_source_goal_id: None,
                    verify_source_status: None,
                    verify_source_updated_at_ms: None,
                    output_path: None,
                    macos_source_codex_dir: None,
                };
                let w_indep = upsert_goal_row_on_conn(&cas_dst, &repair_cas).unwrap();
                assert!(
                    w_indep.is_some(),
                    "CAS repair must withhold when destination holds independent decision"
                );
                let indep_st: String = cas_dst
                    .query_row(
                        "SELECT status FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    indep_st, "complete",
                    "independent destination completion with earlier timestamp must be preserved"
                );

                // R18 P1 regressions:
                // 1) Grok intermediate `tool_call_update` (`status: "in_progress"`) on a pending
                //    human-blocking tool MUST NOT clear `pending_human_tools` or allow ActiveGoal!
                let grok_prog_tmp = TempDir::new().unwrap();
                let grok_prog_dir = grok_prog_tmp
                    .path()
                    .join(".grok/sessions/%2Fworkspace/grok-in-progress-human");
                fs::create_dir_all(grok_prog_dir.join("goal")).unwrap();
                fs::write(
                    grok_prog_dir.join("summary.json"),
                    r#"{"cwd":"/workspace"}"#,
                )
                .unwrap();
                fs::write(
                    grok_prog_dir.join("goal/state.json"),
                    r#"{"status":"active","objective":"Keep working"}"#,
                )
                .unwrap();
                fs::write(
                    grok_prog_dir.join("updates.jsonl"),
                    concat!(
                        "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"text\":\"exact prompt\"}}}}\n",
                        "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"tool_call\",\"toolCallId\":\"tc-1\",\"title\":\"request_user_input\"}}}\n",
                        "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"tool_call_update\",\"toolCallId\":\"tc-1\",\"status\":\"in_progress\"}}}\n"
                    ),
                )
                .unwrap();
                let det_grok_prog = inspect_cage_session_with_evidence(
                    "grok",
                    grok_prog_tmp.path(),
                    &PathBuf::from("/workspace"),
                    None,
                    &PreLaunchCodexGoals::known_empty(),
                    &ev_goal,
                );
                assert!(
                    matches!(
                        det_grok_prog.state,
                        SessionInterruptState::HumanBlockedOrPaused { .. }
                    ),
                    "intermediate in_progress tool_call_update must NOT clear pending human-blocking tool"
                );
                assert!(!decide_continuation("grok", &det_grok_prog).should_auto_continue);

                // 2) Prepublication replacement losing fresh publication (EEXIST ->
                //    `preserve_any_existing_row: true`) MUST preserve winning writer's
                //    independent goal even when its timestamp is earlier than replacement!
                let mut eexist_fallback = repair_cas.clone();
                eexist_fallback.expected_goal_id = None;
                eexist_fallback.expected_status = None;
                eexist_fallback.expected_updated_at_ms = None;
                eexist_fallback.require_existing_row = false;
                eexist_fallback.preserve_any_existing_row = true;
                let w_eexist = upsert_goal_row_on_conn(&cas_dst, &eexist_fallback).unwrap();
                assert!(
                    w_eexist.is_some(),
                    "EEXIST fresh-publication fallback MUST preserve winning writer's independent row"
                );
                let still_complete: String = cas_dst
                    .query_row(
                        "SELECT status FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(still_complete, "complete");

                // 3) Full 8-column repair CAS (`expected_full_row`) MUST withhold if destination
                //    edited ONLY `objective` while keeping ALL other 7 columns identical!
                cas_dst
                    .execute(
                        "UPDATE thread_goals SET goal_id = 'g-orig', objective = 'User edited objective', status = 'active', token_budget = NULL, tokens_used = 0, time_used_seconds = 0, created_at_ms = 100, updated_at_ms = 4 WHERE thread_id = ?1",
                        [tid],
                    )
                    .unwrap();
                let mut full_cas = repair_cas.clone();
                full_cas.expected_full_row = Some(ExpectedCodexGoalFullRow {
                    goal_id: "g-orig".into(),
                    objective: "Original objective".into(),
                    status: "active".into(),
                    token_budget: None,
                    tokens_used: 0,
                    time_used: 0,
                    created_ms: 100,
                    updated_ms: 4,
                });
                let w_full_cas = upsert_goal_row_on_conn(&cas_dst, &full_cas).unwrap();
                assert!(
                    w_full_cas.is_some(),
                    "full-row CAS must withhold when ONLY objective changed under identical remaining 7 columns"
                );
                let edited_obj: String = cas_dst
                    .query_row(
                        "SELECT objective FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(edited_obj, "User edited objective");

                // 4) R19 P1 regression: EEXIST fallback (`preserve_any_existing_row = true`) against
                //    a destination DB holding a DIFFERENT thread MUST insert our thread as `active`,
                //    and subsequent post-commit repair (`preserve_any_existing_row = false` + full
                //    8-column CAS) MUST reconcile our own row to `paused` without self-blocking!
                let diff_tid = "thread-r19-eexist-own";
                let mut eexist_insert = repair_cas.clone();
                eexist_insert.thread_id = diff_tid.into();
                eexist_insert.goal_id = "g-own".into();
                eexist_insert.objective = "Own Goal".into();
                eexist_insert.target_status = "active".into();
                eexist_insert.activate = true;
                eexist_insert.expected_goal_id = None;
                eexist_insert.expected_status = None;
                eexist_insert.expected_updated_at_ms = None;
                eexist_insert.expected_full_row = None;
                eexist_insert.require_existing_row = false;
                eexist_insert.preserve_any_existing_row = true;
                assert!(
                    upsert_goal_row_on_conn(&cas_dst, &eexist_insert)
                        .unwrap()
                        .is_none(),
                    "EEXIST fallback on absent thread must insert cleanly despite another thread in DB"
                );
                let mut own_repair = eexist_insert.clone();
                own_repair.preserve_any_existing_row = false; // scoped to fallback only!
                own_repair.activate = false;
                own_repair.target_status = "paused".into();
                own_repair.updated_ms = 999;
                own_repair.require_existing_row = true;
                own_repair.expected_goal_id = Some("g-own".into());
                own_repair.expected_status = Some("active".into());
                own_repair.expected_updated_at_ms = Some(eexist_insert.updated_ms);
                own_repair.expected_full_row = Some(ExpectedCodexGoalFullRow::from_payload(
                    &eexist_insert,
                    "active",
                ));
                assert!(
                    upsert_goal_row_on_conn(&cas_dst, &own_repair)
                        .unwrap()
                        .is_none(),
                    "post-commit repair on migration's own EEXIST-inserted row must reconcile to paused"
                );
                let own_st: String = cas_dst
                    .query_row(
                        "SELECT status FROM thread_goals WHERE thread_id = ?1",
                        [diff_tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(own_st, "paused");

                // Cleared destination row -> CAS repair MUST NOT resurrect, and conditional delete reports already absent!
                cas_dst
                    .execute("DELETE FROM thread_goals WHERE thread_id = ?1", [tid])
                    .unwrap();
                let w_cleared = upsert_goal_row_on_conn(&cas_dst, &repair_cas).unwrap();
                assert!(
                    w_cleared.is_some(),
                    "CAS repair must NOT resurrect cleared destination row"
                );
                let cnt_after_repair: i64 = cas_dst
                    .query_row(
                        "SELECT COUNT(*) FROM thread_goals WHERE thread_id = ?1",
                        [tid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(cnt_after_repair, 0);
                let mut del_absent = repair_cas.clone();
                del_absent.target_status = PINNED_MERGE_DELETE_SENTINEL.into();
                let w_absent_del = upsert_goal_row_on_conn(&cas_dst, &del_absent).unwrap();
                assert!(
                    w_absent_del.is_some(),
                    "conditional delete on already-absent row must report already absent"
                );
            }
        }
    }

    #[test]
    fn virtual_projected_workspaces_rebind_discovery_and_migration() {
        let tmp = TempDir::new().unwrap();
        let old_cage = prepare_account_cage_home(
            tmp.path(),
            Some(101),
            &cage_profile("Asia/Singapore", "SG", "en_SG.UTF-8"),
        )
        .unwrap();
        let new_cage = prepare_account_cage_home(
            tmp.path(),
            Some(102),
            &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
        )
        .unwrap();

        // Verify canonical agent home env mapping (including `GEMINI_CLI_HOME` alongside
        // `GEMINI_HOME`, and `GROK_HOME`).
        let envs: HashMap<&str, PathBuf> = cage_agent_home_env(&old_cage.home_dir)
            .into_iter()
            .collect();
        assert_eq!(envs["CLAUDE_CONFIG_DIR"], old_cage.home_dir.join(".claude"));
        assert_eq!(envs["CODEX_HOME"], old_cage.home_dir.join(".codex"));
        assert_eq!(envs["GEMINI_CLI_HOME"], old_cage.home_dir);
        assert_eq!(envs["GEMINI_HOME"], old_cage.home_dir.join(".gemini"));
        assert_eq!(envs["GROK_HOME"], old_cage.home_dir.join(".grok"));

        // Exercise canonical Linux/WSL2 projected virtual paths (`/home/dev/project`,
        // `/mnt/c/Users/dev/project`) AND legacy `/workspace/legacy`.
        for (idx, virt_ws) in [
            "/home/dev/project",
            "/mnt/c/Users/dev/project",
            "/workspace/legacy",
        ]
        .iter()
        .enumerate()
        {
            let ws = PathBuf::from(virt_ws);
            let ws_trailing = PathBuf::from(format!("{virt_ws}/"));

            // 1. Claude: discovery (even with trailing slash) & clean migration without `.claude.json`.
            fs::write(
                old_cage.home_dir.join(".claude.json"),
                r#"{"userID":"acct-101-secret"}"#,
            )
            .unwrap();
            let c_sid = format!("claude-virt-{idx}");
            let c_dir = old_cage
                .home_dir
                .join(".claude/projects")
                .join(project_dir_key(&ws));
            fs::create_dir_all(&c_dir).unwrap();
            fs::write(
                c_dir.join(format!("{c_sid}.jsonl")),
                r#"{"type":"user","message":{"role":"user","content":"continue work"}}"#,
            )
            .unwrap();
            // Plant sibling project that MUST NOT match!
            let sibling_ws = PathBuf::from(format!("{virt_ws}-other"));
            let sibling_dir = old_cage
                .home_dir
                .join(".claude/projects")
                .join(project_dir_key(&sibling_ws));
            fs::create_dir_all(&sibling_dir).unwrap();
            fs::write(
                sibling_dir.join("sibling.jsonl"),
                r#"{"type":"user","message":{"role":"user","content":"other project"}}"#,
            )
            .unwrap();

            let det_claude = inspect_cage_session(
                "claude",
                &old_cage.home_dir,
                &ws_trailing,
                None,
                &PreLaunchCodexGoals::known_empty(),
            );
            assert_eq!(det_claude.session_id.as_deref(), Some(c_sid.as_str()));
            assert!(matches!(
                det_claude.state,
                SessionInterruptState::PendingUserPromptPersisted { .. }
            ));
            let migrated = migrate_session_for_rebind("claude", &old_cage, &new_cage, &det_claude)
                .unwrap()
                .unwrap();
            assert_eq!(migrated, c_sid);
            assert!(
                new_cage
                    .home_dir
                    .join(".claude/projects")
                    .join(project_dir_key(&ws))
                    .join(format!("{c_sid}.jsonl"))
                    .is_file()
            );
            assert!(!new_cage.home_dir.join(".claude.json").exists());

            // 2. Codex: exact virtual cwd match + rollout migration.
            let x_sid = format!("codex-virt-{idx}");
            let rdir = old_cage.home_dir.join(".codex/sessions/2026/12/08");
            fs::create_dir_all(&rdir).unwrap();
            fs::write(
                rdir.join(format!("rollout-2026-12-08T10-00-0{idx}-{x_sid}.jsonl")),
                format!(
                    "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{x_sid}\",\"cwd\":\"{virt_ws}\"}}}}\n\
                     {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"continue\"}}]}}}}\n"
                ),
            )
            .unwrap();
            let det_codex = inspect_cage_session(
                "codex",
                &old_cage.home_dir,
                &ws_trailing,
                None,
                &PreLaunchCodexGoals::known_empty(),
            );
            assert_eq!(det_codex.session_id.as_deref(), Some(x_sid.as_str()));
            let x_migrated = migrate_session_for_rebind("codex", &old_cage, &new_cage, &det_codex)
                .unwrap()
                .unwrap();
            assert_eq!(x_migrated, x_sid);
            assert!(
                new_cage
                    .home_dir
                    .join(".codex/sessions/2026/12/08")
                    .join(format!("rollout-2026-12-08T10-00-0{idx}-{x_sid}.jsonl"))
                    .is_file()
            );

            // 3. Grok: `$GROK_HOME/sessions/<percent-encoded-cwd>/<sid>` discovery & migration.
            let g_sid = format!("grok-virt-{idx}");
            let encoded = urlencoding::encode(virt_ws);
            let g_dir = old_cage
                .home_dir
                .join(".grok/sessions")
                .join(encoded.as_ref())
                .join(&g_sid);
            fs::create_dir_all(&g_dir).unwrap();
            fs::write(
                g_dir.join("summary.json"),
                format!("{{\"cwd\":\"{virt_ws}\"}}"),
            )
            .unwrap();
            fs::write(
                g_dir.join("updates.jsonl"),
                r#"{"params":{"update":{"sessionUpdate":"user_message_chunk","content":{"text":"ship it"}}}}"#,
            )
            .unwrap();
            fs::write(
                old_cage.home_dir.join(".grok/auth.json"),
                r#"{"token":"secret"}"#,
            )
            .unwrap();

            let det_grok = inspect_cage_session(
                "grok",
                &old_cage.home_dir,
                &ws_trailing,
                None,
                &PreLaunchCodexGoals::known_empty(),
            );
            assert_eq!(det_grok.session_id.as_deref(), Some(g_sid.as_str()));
            let g_migrated = migrate_session_for_rebind("grok", &old_cage, &new_cage, &det_grok)
                .unwrap()
                .unwrap();
            assert_eq!(g_migrated, g_sid);
            assert!(
                new_cage
                    .home_dir
                    .join(".grok/sessions")
                    .join(encoded.as_ref())
                    .join(&g_sid)
                    .join("updates.jsonl")
                    .is_file()
            );
            assert!(!new_cage.home_dir.join(".grok/auth.json").exists());
        }
    }

    #[test]
    fn macos_native_account_cage_rebind_migration_for_shared_dev_workspace() {
        let tmp = TempDir::new().unwrap();
        // Exercise migration between two `<state_dir>/cages/<account_key>/home` dirs while
        // verifying macOS APFS `/private/Users` and `/System/Volumes/Data/Users` alias equivalence.
        let acct_a = prepare_account_cage_home(
            tmp.path(),
            Some(201),
            &cage_profile("Asia/Tokyo", "JP", "ja_JP.UTF-8"),
        )
        .unwrap();
        let acct_b = prepare_account_cage_home(
            tmp.path(),
            Some(202),
            &cage_profile("America/Los_Angeles", "US", "en_US.UTF-8"),
        )
        .unwrap();
        assert_ne!(acct_a.home_dir, acct_b.home_dir);
        assert!(acct_a.home_dir.ends_with("home"));
        assert!(acct_b.home_dir.ends_with("home"));

        let virt_ws = PathBuf::from("/Users/Shared/dev/project");
        let aliases = equivalent_workspace_paths(&virt_ws);
        assert!(aliases.contains(&PathBuf::from("/private/Users/Shared/dev/project")));
        assert!(aliases.contains(&PathBuf::from(
            "/System/Volumes/Data/Users/Shared/dev/project"
        )));
        assert_eq!(
            canonicalize_workspace_virtual_path(Path::new("/private/Users/Shared/dev/project")),
            virt_ws
        );
        assert_eq!(
            canonicalize_workspace_virtual_path(Path::new(
                "/System/Volumes/Data/Users/Shared/dev/project"
            )),
            virt_ws
        );

        // 1. Claude: identical virtual path `/Users/Shared/dev/project` migrates Account A -> Account B.
        fs::write(
            acct_a.home_dir.join(".claude.json"),
            r#"{"userID":"macos-acct-a-secret"}"#,
        )
        .unwrap();
        let claude_sid = "macos-claude-sess-1";
        let claude_proj = acct_a
            .home_dir
            .join(".claude/projects")
            .join(project_dir_key(&virt_ws));
        fs::create_dir_all(&claude_proj).unwrap();
        fs::write(
            claude_proj.join(format!("{claude_sid}.jsonl")),
            r#"{"type":"attachment","attachment":{"type":"goal_status","met":false,"condition":"ship macOS seatbelt"}}"#,
        )
        .unwrap();

        let det_claude = inspect_cage_session(
            "claude",
            &acct_a.home_dir,
            &virt_ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(det_claude.session_id.as_deref(), Some(claude_sid));
        assert!(matches!(
            det_claude.state,
            SessionInterruptState::ActiveGoal { .. }
        ));
        migrate_session_for_rebind("claude", &acct_a, &acct_b, &det_claude).unwrap();
        assert!(
            acct_b
                .home_dir
                .join(".claude/projects")
                .join(project_dir_key(&virt_ws))
                .join(format!("{claude_sid}.jsonl"))
                .is_file()
        );
        assert!(!acct_b.home_dir.join(".claude.json").exists());

        // 2. Codex: APFS firmlink alias `/System/Volumes/Data/Users/Shared/dev/project` matches
        //    `/Users/Shared/dev/project`, migrates rollout + single-thread goal, never copies auth.
        let codex_sid = "01a21abb-0000-7000-8000-000000000201";
        let codex_rdir = acct_a.home_dir.join(".codex/sessions/2026/12/08");
        fs::create_dir_all(&codex_rdir).unwrap();
        fs::write(
            acct_a.home_dir.join(".codex/auth.json"),
            r#"{"token":"secret"}"#,
        )
        .unwrap();
        fs::write(
            acct_a.home_dir.join(".codex/installation_id"),
            "acct-a-install",
        )
        .unwrap();
        fs::write(
            codex_rdir.join(format!("rollout-2026-12-08T11-00-00-{codex_sid}.jsonl")),
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{codex_sid}\",\"cwd\":\"/System/Volumes/Data/Users/Shared/dev/project\"}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"finish seatbelt\"}}]}}}}\n"
            ),
        )
        .unwrap();
        let gdb = acct_a.home_dir.join(".codex/goals_1.sqlite");
        let conn = Connection::open(&gdb).unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_goals (
                thread_id TEXT PRIMARY KEY NOT NULL,
                goal_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL,
                token_budget INTEGER,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                time_used_seconds INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE thread_goal_continuation_deferrals (
                thread_id TEXT PRIMARY KEY NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals VALUES (?1,'g-mac','Ship macOS native projection','usage_limited',NULL,10,5,1,2)",
            [codex_sid],
        )
        .unwrap();
        drop(conn);

        let det_codex = inspect_cage_session(
            "codex",
            &acct_a.home_dir,
            &virt_ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(det_codex.session_id.as_deref(), Some(codex_sid));
        assert!(matches!(
            det_codex.state,
            SessionInterruptState::ActiveGoal { .. }
        ));
        migrate_session_for_rebind("codex", &acct_a, &acct_b, &det_codex).unwrap();
        assert!(
            acct_b
                .home_dir
                .join(".codex/sessions/2026/12/08")
                .join(format!("rollout-2026-12-08T11-00-00-{codex_sid}.jsonl"))
                .is_file()
        );
        assert!(!acct_b.home_dir.join(".codex/auth.json").exists());
        assert!(!acct_b.home_dir.join(".codex/installation_id").exists());
        let dst_conn = Connection::open(acct_b.home_dir.join(".codex/goals_1.sqlite")).unwrap();
        let dst_status: String = dst_conn
            .query_row(
                "SELECT status FROM thread_goals WHERE thread_id = ?1",
                [codex_sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dst_status, "active");

        // 3. Grok: percent-encoded `/Users/Shared/dev/project` migrates Account A -> Account B.
        let grok_sid = "macos-grok-sess-1";
        let grok_enc = urlencoding::encode("/Users/Shared/dev/project");
        let grok_dir = acct_a
            .home_dir
            .join(".grok/sessions")
            .join(grok_enc.as_ref())
            .join(grok_sid);
        fs::create_dir_all(grok_dir.join("goal")).unwrap();
        fs::write(
            grok_dir.join("summary.json"),
            r#"{"cwd":"/Users/Shared/dev/project"}"#,
        )
        .unwrap();
        fs::write(grok_dir.join("updates.jsonl"), "{}\n").unwrap();
        fs::write(
            grok_dir.join("goal/state.json"),
            r#"{"status":"infra_paused","objective":"verify nfs projection"}"#,
        )
        .unwrap();
        fs::write(acct_a.home_dir.join(".grok/auth.json"), r#"{"key":"a"}"#).unwrap();

        let det_grok = inspect_cage_session(
            "grok",
            &acct_a.home_dir,
            &virt_ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(det_grok.session_id.as_deref(), Some(grok_sid));
        migrate_session_for_rebind("grok", &acct_a, &acct_b, &det_grok).unwrap();
        assert!(
            acct_b
                .home_dir
                .join(".grok/sessions")
                .join(grok_enc.as_ref())
                .join(grok_sid)
                .join("goal/state.json")
                .is_file()
        );
        assert!(!acct_b.home_dir.join(".grok/auth.json").exists());

        // 4. AGY / Gemini (`GEMINI_CLI_HOME = <cage>`, `GEMINI_HOME = <cage>/.gemini`):
        //    migrates DB + brain cleanly while keeping OAuth tokens strictly isolated.
        let agy_sid = "macos-agy-conv-1";
        let conv_dir = acct_a
            .home_dir
            .join(".gemini/antigravity-cli/conversations");
        let brain_logs = acct_a.home_dir.join(format!(
            ".gemini/antigravity-cli/brain/{agy_sid}/.system_generated/logs"
        ));
        fs::create_dir_all(&conv_dir).unwrap();
        fs::create_dir_all(&brain_logs).unwrap();
        fs::write(conv_dir.join(format!("{agy_sid}.db")), b"sqlite-stub").unwrap();
        fs::write(
            brain_logs.join("transcript.jsonl"),
            r#"{"source":"USER_EXPLICIT","content":"<USER_REQUEST>/goal complete macOS seatbelt</USER_REQUEST>"}"#,
        )
        .unwrap();
        fs::write(
            acct_a
                .home_dir
                .join(".gemini/antigravity-cli/antigravity-oauth-token"),
            "secret-oauth-token",
        )
        .unwrap();
        fs::write(
            acct_a.home_dir.join(".gemini/oauth_creds.json"),
            r#"{"access_token":"secret"}"#,
        )
        .unwrap();

        let det_agy = inspect_cage_session(
            "agy",
            &acct_a.home_dir,
            &virt_ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
        );
        assert_eq!(det_agy.session_id.as_deref(), Some(agy_sid));
        assert!(matches!(
            det_agy.state,
            SessionInterruptState::ActiveGoal { .. }
        ));
        migrate_session_for_rebind("agy", &acct_a, &acct_b, &det_agy).unwrap();
        assert!(
            acct_b
                .home_dir
                .join(format!(
                    ".gemini/antigravity-cli/conversations/{agy_sid}.db"
                ))
                .is_file()
        );
        assert!(
            acct_b
                .home_dir
                .join(format!(
                    ".gemini/antigravity-cli/brain/{agy_sid}/.system_generated/logs/transcript.jsonl"
                ))
                .is_file()
        );
        assert!(
            !acct_b
                .home_dir
                .join(".gemini/antigravity-cli/antigravity-oauth-token")
                .exists()
        );
        assert!(!acct_b.home_dir.join(".gemini/oauth_creds.json").exists());
    }

    #[test]
    fn r4_p1_07_host_projected_codex_goal_revalidation_withholds_when_paused_before_handoff() {
        let tmp = tempfile::tempdir().unwrap();
        let codex_home = tmp.path().join("relocated-codex");
        let sessions_dir = codex_home.join("sessions/2026/12/30");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let sid = "77777777-7777-4777-8777-777777777777";
        let rollout = sessions_dir.join(format!("rollout-2026-12-30T10-00-00-{sid}.jsonl"));
        fs::write(
            &rollout,
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{sid}\",\"cwd\":\"{}\"}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":\"run goal\"}}}}\n",
                ws.display()
            ),
        )
        .unwrap();

        // Create Codex `goals_1.sqlite` with an active goal for `sid`.
        let db_path = codex_home.join("goals_1.sqlite");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_goals (
                thread_id TEXT PRIMARY KEY NOT NULL,
                goal_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active','paused','blocked','usage_limited','budget_limited','complete')),
                token_budget INTEGER,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                time_used_seconds INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals (thread_id, goal_id, objective, status, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![sid, "goal-1", "Finish audit", "active", 1000i64, 1000i64],
        )
        .unwrap();
        drop(conn);

        let mut det = inspect_cage_session_with_provider_home(
            "codex",
            tmp.path(),
            Some(&codex_home),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
            &GrokLaunchEvidence::default(),
        );
        assert_eq!(det.session_id.as_deref(), Some(sid));
        assert!(matches!(
            det.state,
            SessionInterruptState::ActiveGoal { .. }
        ));

        // User pauses the goal natively between 409 inspection and handoff!
        let conn2 = rusqlite::Connection::open(&db_path).unwrap();
        conn2
            .execute(
                "UPDATE thread_goals SET status = 'paused', updated_at_ms = 2000 WHERE thread_id = ?1",
                [sid],
            )
            .unwrap();
        drop(conn2);

        revalidate_codex_goal_for_rebind(&codex_home, sid, &mut det).unwrap();
        assert!(
            matches!(
                det.state,
                SessionInterruptState::HumanBlockedOrPaused { .. }
            ),
            "paused goal before handoff MUST downgrade to HumanBlockedOrPaused, got {:?}",
            det.state
        );
        let decision = decide_continuation("codex", &det);
        assert!(!decision.should_auto_continue);
        assert!(decision.continuation_prompt.is_none());
    }

    #[test]
    fn r5_p1_04_host_projected_rebind_never_reactivates_goal_paused_before_inspection() {
        let tmp = tempfile::tempdir().unwrap();
        let codex_home = tmp.path().join("relocated-codex");
        let sessions_dir = codex_home.join("sessions/2026/12/30");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let sid = "88888888-8888-4888-8888-888888888888";
        let rollout = sessions_dir.join(format!("rollout-2026-12-30T10-00-00-{sid}.jsonl"));
        fs::write(
            &rollout,
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{sid}\",\"cwd\":\"{}\"}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":\"run goal\"}}}}\n",
                ws.display()
            ),
        )
        .unwrap();

        // Goal was active at launch (`PreLaunchCodexGoals::known_empty()`), then
        // paused natively by the user BEFORE 409 inspection!
        let db_path = codex_home.join("goals_1.sqlite");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_goals (
                thread_id TEXT PRIMARY KEY NOT NULL,
                goal_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active','paused','blocked','usage_limited','budget_limited','complete')),
                token_budget INTEGER,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                time_used_seconds INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals (thread_id, goal_id, objective, status, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![sid, "goal-paused", "Do not reactivate", "paused", 1000i64, 1500i64],
        )
        .unwrap();
        drop(conn);

        let mut det = inspect_cage_session_with_provider_home(
            "codex",
            tmp.path(),
            Some(&codex_home),
            &ws,
            None,
            &PreLaunchCodexGoals::known_empty(),
            &GrokLaunchEvidence::default(),
        );
        // Even if generic cage inspection saw `paused` with empty pre-launch paused set,
        // host-projected revalidation MUST withhold auto-continue AND MUST NOT mutate
        // the native `goals_1.sqlite` row back to `active`!
        revalidate_codex_goal_for_rebind(&codex_home, sid, &mut det).unwrap();
        assert!(
            matches!(
                det.state,
                SessionInterruptState::HumanBlockedOrPaused { .. }
            ),
            "goal paused natively before 409 inspection MUST downgrade to HumanBlockedOrPaused, got {:?}",
            det.state
        );
        let decision = decide_continuation("codex", &det);
        assert!(!decision.should_auto_continue);
        assert!(decision.continuation_prompt.is_none());

        // Verify native `goals_1.sqlite` was NEVER mutated back to `active`!
        let conn_check = rusqlite::Connection::open(&db_path).unwrap();
        let status_after: String = conn_check
            .query_row(
                "SELECT status FROM thread_goals WHERE thread_id = ?1",
                [sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status_after, "paused");
    }
}
