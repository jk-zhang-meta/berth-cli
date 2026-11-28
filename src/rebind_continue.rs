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

use crate::providers::claude_code::project_dir_key;
use crate::sandbox::AccountCageHome;

/// Exhaustive interruption state detected in the old Cage right after a
/// `409 cage_rebind_required` stops an agent attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionInterruptState {
    /// Active autonomous `/goal` loop (active, interrupted, usage-limited, or
    /// auto-paused during this run).
    ActiveGoal {
        objective: Option<String>,
        source: &'static str,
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

/// Snapshots `thread_id`s whose Codex goal was ALREADY `paused` or `blocked`
/// BEFORE this launch started, so we never auto-resume a user-paused or
/// pre-existing human-blocked goal during rebind.
///
/// Security: NEVER calls `rusqlite::Connection::open` on a writable cage pathname.
/// Copies `goals_1.sqlite` (and optional `-wal`) strictly through kernel-pinned `dir_fd`
/// reads into a private host `TempDir` before opening SQLite in read-only query mode.
pub fn snapshot_codex_paused_goals(codex_home: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(Some((_staged_tmp, conn))) = stage_codex_sqlite_readonly(codex_home) else {
        return out;
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT thread_id FROM thread_goals WHERE LOWER(status) IN ('paused', 'blocked')",
    ) else {
        return out;
    };
    if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
        for tid in rows.flatten() {
            out.insert(tid);
        }
    }
    out
}

/// Evidence collected around an interrupted Grok launch so automatic rebind migration NEVER
/// claims a sibling Grok conversation (even when the interrupted launch had zero persisted
/// updates and exactly one sibling conversation changed in the shared cage!).
#[derive(Debug, Clone, Default)]
pub struct GrokLaunchEvidence {
    /// Explicit `--resume <id>` / `-r <id>` passed on CLI argv, if any.
    pub explicit_resume_id: Option<String>,
    /// Non-interactive prompt text (`-p` / `--prompt`) passed on CLI argv, if any.
    pub expected_prompt: Option<String>,
    /// Existing Grok session directory IDs present BEFORE this launch began.
    pub pre_launch_session_ids: BTreeSet<String>,
    /// True if another sibling Grok process was concurrently active in this cage at launch
    /// start or during rebind inspection.
    pub sibling_launch_overlapped: bool,
}

/// Host-only per-cage active launch lockfile guard (`<cage_root>/.active-launches/<agent>-<id>.lock`,
/// never mounted inside guest). Tracks whether another sibling launch of the same agent overlapped
/// this launch's execution window so Grok rebind can fail closed instead of stealing a sibling's
/// newly created session when our own launch persisted zero updates!
pub struct CageActiveLaunchGuard {
    lock_dir: PathBuf,
    lock_path: PathBuf,
    agent_prefix: String,
    _file: fs::File,
    overlapped_at_start: bool,
}

impl CageActiveLaunchGuard {
    pub fn acquire(cage_root_dir: &Path, agent: &str) -> Option<Self> {
        let lock_dir = cage_root_dir.join(".active-launches");
        crate::sandbox::create_private_dir_all_0700(&lock_dir).ok()?;
        let agent_prefix = format!("{agent}-");
        let lock_path = lock_dir.join(format!("{agent_prefix}{}.lock", uuid::Uuid::new_v4().simple()));
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .ok()?;
        file.lock().ok()?;
        let overlapped_at_start = has_other_active_launch_lock(&lock_dir, &agent_prefix, &lock_path);
        Some(Self {
            lock_dir,
            lock_path,
            agent_prefix,
            _file: file,
            overlapped_at_start,
        })
    }

    pub fn sibling_overlapped(&self) -> bool {
        self.overlapped_at_start
            || has_other_active_launch_lock(&self.lock_dir, &self.agent_prefix, &self.lock_path)
    }
}

impl Drop for CageActiveLaunchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn has_other_active_launch_lock(lock_dir: &Path, agent_prefix: &str, self_path: &Path) -> bool {
    let Ok(rd) = fs::read_dir(lock_dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p == self_path {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with(agent_prefix) || !name.ends_with(".lock") {
            continue;
        }
        if let Ok(f) = fs::OpenOptions::new().read(true).write(true).open(&p) {
            match f.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) => return true,
                Ok(()) => {
                    // Stale unlinked/crashed lock file: leave/drop cleanly without treating as live.
                    drop(f);
                }
                Err(_) => {}
            }
        }
    }
    false
}

/// Snapshots existing Grok session directory IDs under `<home_dir>/.grok/sessions/*/*`
/// BEFORE a launch starts so a brand-new launch with zero updates NEVER claims a pre-existing
/// sibling session that happened to update during the launch window!
pub fn snapshot_grok_session_ids(home_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let sessions_dir = home_dir.join(".grok").join("sessions");
    let Ok(ws_dirs) = fs::read_dir(&sessions_dir) else {
        return out;
    };
    for ws_ent in ws_dirs.flatten() {
        if !ws_ent.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false) {
            continue;
        }
        if let Ok(sess_dirs) = fs::read_dir(ws_ent.path()) {
            for s_ent in sess_dirs.flatten() {
                if s_ent.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false) {
                    if let Some(name) = s_ent.file_name().to_str() {
                        out.insert(name.to_string());
                    }
                }
            }
        }
    }
    out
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
    pre_launch_codex_paused_goals: &BTreeSet<String>,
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
    pre_launch_codex_paused_goals: &BTreeSet<String>,
    grok_evidence: &GrokLaunchEvidence,
) -> DetectedCageSession {
    let min_mtime = launch_started_at.map(|t| t.checked_sub(Duration::from_secs(2)).unwrap_or(t));
    match agent {
        "claude" => inspect_claude_cage(old_home, workspace, min_mtime),
        "codex" => inspect_codex_cage(old_home, workspace, min_mtime, pre_launch_codex_paused_goals),
        "grok" => inspect_grok_cage(old_home, workspace, min_mtime, grok_evidence),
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
pub fn decide_continuation(agent: &str, detected: &DetectedCageSession) -> ContinuationDecision {
    match &detected.state {
        SessionInterruptState::ActiveGoal { objective, source } => {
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
/// from `old_home` into `new_home`.
///
/// Security guarantee: NEVER copies `.claude.json` (`userID`/`anonymousId`),
/// `.codex/installation_id`, `.codex/auth.json`, `.codex/thread-writer-locks`,
/// `.gemini/antigravity-cli/antigravity-oauth-token`, or `.grok` auth files.
pub fn migrate_session_for_rebind(
    agent: &str,
    old_home: &AccountCageHome,
    new_home: &AccountCageHome,
    detected: &DetectedCageSession,
) -> Result<Option<String>> {
    let Some(sid) = detected.session_id.clone() else {
        return Ok(None);
    };
    if old_home.home_dir == new_home.home_dir {
        // Same cage directory (rare): still ensure Codex goal row is active if ActiveGoal.
        if agent == "codex"
            && matches!(detected.state, SessionInterruptState::ActiveGoal { .. })
        {
            let expect_goal_row = matches!(
                detected.state,
                SessionInterruptState::ActiveGoal { source, .. } if source.contains("goals_1.sqlite")
            );
            migrate_codex_goal_row(
                &old_home.home_dir.join(".codex"),
                &new_home.home_dir.join(".codex"),
                &sid,
                true,
                expect_goal_row,
            )?;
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
            let activate_goal =
                matches!(detected.state, SessionInterruptState::ActiveGoal { .. });
            let expect_goal_row = matches!(
                detected.state,
                SessionInterruptState::ActiveGoal { source, .. } if source.contains("goals_1.sqlite")
            );
            migrate_codex_goal_row(
                &old_home.home_dir.join(".codex"),
                &new_home.home_dir.join(".codex"),
                &sid,
                activate_goal,
                expect_goal_row,
            )?;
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
                if let Some(bytes) = crate::sandbox::read_optional_regular_file_under_anchor(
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
            if let Some(bytes) = crate::sandbox::read_optional_regular_file_under_anchor(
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
    workspace: &Path,
    min_mtime: Option<SystemTime>,
) -> DetectedCageSession {
    let projects = old_home.join(".claude").join("projects");
    let ws_dir = projects.join(project_dir_key(workspace));
    // Strictly scope transcript lookup to direct `*.jsonl` files inside the launch
    // workspace directory (depth 1, never recursive subdirs or account-wide fallback)
    // so concurrent projects sharing an account can NEVER hijack each other on rebind!
    let candidates = matching_direct_files(&ws_dir, min_mtime, |p| {
        p.extension().and_then(|e| e.to_str()) == Some("jsonl")
    });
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
    let sid = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(String::from);

    let Ok(raw_bytes) = crate::sandbox::read_regular_file_under_anchor(
        old_home,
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
                                last_turn = LastTurnKind::UserPrompt(clip_chars(joined.trim(), 120));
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
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => SessionInterruptState::PendingUserPromptPersisted {
                prompt_preview: (!preview.is_empty()).then_some(preview),
            },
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
    workspace: &Path,
    min_mtime: Option<SystemTime>,
    pre_launch_paused_goals: &BTreeSet<String>,
) -> DetectedCageSession {
    let codex_home = old_home.join(".codex");
    let sessions_dir = codex_home.join("sessions");
    let ws_norm = workspace.to_string_lossy().trim_end_matches('/').to_string();
    let candidates = matching_files(&sessions_dir, min_mtime, |p| {
        if !p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("rollout-") && n.ends_with(".jsonl"))
        {
            return false;
        }
        // Fail closed when `session_meta.payload.cwd` is missing/unreadable, and require
        // exact workspace cwd match so concurrent sessions under one Git root never cross-migrate.
        let Some(rollout_cwd) = extract_codex_rollout_cwd(old_home, p) else {
            return false;
        };
        let norm = rollout_cwd.trim_end_matches('/');
        norm == ws_norm
    });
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

    let Ok(raw_bytes) = crate::sandbox::read_regular_file_under_anchor(
        old_home,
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
        if let Some((status, objective)) = read_codex_goal_row(&codex_home, tid) {
            let st_lower = status.to_ascii_lowercase();
            match st_lower.as_str() {
                "blocked" => {
                    // Empirically verified on Codex 0.172.0: when an active goal turn fails
                    // with our 409/400 `cage_rebind_in_progress`, Codex's internal goal harness
                    // auto-flips `thread_goals.status` to `blocked` ("Goal stalled (/goal resume)")
                    // WITHOUT the model calling `update_goal(status="blocked")`. Distinguish that
                    // synthetic rebind-induced stall from a genuine pre-launch or model-declared
                    // human block!
                    let rebind_stalled = !pre_launch_paused_goals.contains(tid)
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
                "paused" if pre_launch_paused_goals.contains(tid) => {
                    return DetectedCageSession {
                        agent: "codex".into(),
                        session_id: thread_id,
                        session_path: Some(path),
                        state: SessionInterruptState::HumanBlockedOrPaused {
                            reason: "Codex `/goal` was already paused by user before this run"
                                .into(),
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
            LastTurnKind::UserPrompt(preview) => SessionInterruptState::PendingUserPromptPersisted {
                prompt_preview: (!preview.is_empty()).then_some(preview),
            },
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

fn grok_session_matches_workspace(old_home: &Path, session_dir: &Path, ws_norm: &str) -> bool {
    let summary_path = session_dir.join("summary.json");
    if let Ok(Some(raw)) = crate::sandbox::read_optional_regular_file_under_anchor(
        old_home,
        &summary_path,
        2 * 1024 * 1024,
    ) && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw)
        && let Some(cwd) = v.get("cwd").and_then(|c| c.as_str())
    {
        return cwd.trim_end_matches('/') == ws_norm;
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
    let norm = decoded.trim_end_matches('/');
    norm == ws_norm || (!ws_norm.is_empty() && norm == Path::new(ws_norm).file_name().and_then(|n| n.to_str()).unwrap_or(""))
}

fn grok_updates_contains_prompt(old_home: &Path, updates_path: &Path, expected_prompt: &str) -> bool {
    let needle = expected_prompt.trim();
    if needle.is_empty() {
        return false;
    }
    let Ok(raw_bytes) = crate::sandbox::read_regular_file_under_anchor(
        old_home,
        updates_path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    ) else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw_bytes);
    if text.contains(needle) {
        return true;
    }
    // Also match JSON-escaped forms of the prompt inside JSONL updates.
    if let Ok(escaped) = serde_json::to_string(needle) {
        let inner = escaped.trim_matches('"');
        if !inner.is_empty() && text.contains(inner) {
            return true;
        }
    }
    false
}

fn inspect_grok_cage(
    old_home: &Path,
    workspace: &Path,
    min_mtime: Option<SystemTime>,
    evidence: &GrokLaunchEvidence,
) -> DetectedCageSession {
    let sessions_dir = old_home.join(".grok").join("sessions");
    let ws_norm = workspace.to_string_lossy();
    let ws_norm = ws_norm.trim_end_matches('/');

    // Require positive ownership evidence tying any selected Grok session to the interrupted
    // launch:
    // 1) Exact workspace match (`summary.json.cwd` or percent-encoded parent dir),
    // 2) If `--resume <id>` was passed: ONLY that exact `<id>`,
    // 3) Otherwise (new launch): EXCLUDE every pre-existing session present before launch so
    //    an active pre-existing sibling can NEVER be claimed when our launch persisted nothing!
    let mut candidates = matching_files(&sessions_dir, min_mtime, |p| {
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
        grok_session_matches_workspace(old_home, sdir, ws_norm)
    });

    // If CLI prompt text was provided for a new launch, require the candidate's `updates.jsonl`
    // to contain that prompt (rejecting any concurrent sibling's unrelated conversation).
    if evidence.explicit_resume_id.is_none() {
        if let Some(ref prompt) = evidence.expected_prompt {
            candidates.retain(|p| grok_updates_contains_prompt(old_home, p, prompt));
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

    // If a concurrent sibling Grok launch overlapped this launch's window AND we have neither
    // an explicit `--resume <id>` nor a verified CLI prompt match in `updates.jsonl`, refuse to
    // copy a sole newly-created candidate (it may belong to the overlapping sibling while our
    // own launch persisted zero updates!).
    if evidence.sibling_launch_overlapped
        && evidence.explicit_resume_id.is_none()
        && evidence.expected_prompt.is_none()
    {
        return DetectedCageSession {
            agent: "grok".into(),
            session_id: None,
            session_path: None,
            state: SessionInterruptState::HumanBlockedOrPaused {
                reason: "concurrent sibling Grok launch overlapped this cage without explicit --resume or prompt ownership evidence; refusing cross-account session copy".into(),
            },
        };
    }

    let session_dir = updates_path.parent().unwrap_or(old_home);
    let sid = session_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(String::from);

    // 1. Check `plan_mode.json` for pending user plan approval.
    let plan_mode_path = session_dir.join("plan_mode.json");
    if let Ok(Some(raw_bytes)) = crate::sandbox::read_optional_regular_file_under_anchor(
        old_home,
        &plan_mode_path,
        4 * 1024 * 1024,
    ) && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw_bytes)
    {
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

    // 2. Check `goal/state.json` (native Grok `/goal` state machine).
    let goal_state_path = session_dir.join("goal").join("state.json");
    if let Ok(Some(raw_bytes)) = crate::sandbox::read_optional_regular_file_under_anchor(
        old_home,
        &goal_state_path,
        4 * 1024 * 1024,
    ) && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw_bytes)
    {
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
            "active"
            | "executing"
            | "interrupted"
            | "infra_paused"
            | "back_off_paused"
            | "no_progress_paused"
            | "paused" => {
                return DetectedCageSession {
                    agent: "grok".into(),
                    session_id: sid,
                    session_path: Some(updates_path),
                    state: SessionInterruptState::ActiveGoal {
                        objective: obj,
                        source: "grok:goal/state.json",
                    },
                };
            }
            _ => {}
        }
    }

    // 3. Inspect `updates.jsonl` ACP stream.
    let mut last_turn = LastTurnKind::None;
    let mut last_tool_name: Option<String> = None;
    let mut pending_human_tools: HashMap<String, String> = HashMap::new();
    if let Ok(raw_bytes) = crate::sandbox::read_regular_file_under_anchor(
        old_home,
        &updates_path,
        crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
    ) {
        let raw = String::from_utf8_lossy(&raw_bytes);
        for line in raw.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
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
                    if let Some(id) = upd.get("toolCallId").and_then(|x| x.as_str()) {
                        pending_human_tools.remove(id);
                    }
                    let status = upd
                        .get("status")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if status == "completed" || status == "failed" || status.is_empty() {
                        last_turn = LastTurnKind::ToolResult;
                    }
                }
                _ => {}
            }
        }
    }

    let state = if let Some((_, tool)) = pending_human_tools.into_iter().next() {
        SessionInterruptState::HumanBlockedOrPaused {
            reason: format!("Grok is awaiting user input for `{tool}`"),
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => SessionInterruptState::PendingUserPromptPersisted {
                prompt_preview: (!preview.is_empty()).then_some(preview),
            },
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
    let agy_root = old_home.join(".gemini").join("antigravity-cli");
    let conv_dir = agy_root.join("conversations");
    let brain_dir = agy_root.join("brain");

    let db_cands = matching_files(&conv_dir, min_mtime, |p| {
        p.extension().and_then(|e| e.to_str()) == Some("db")
    });
    let transcript_cands = matching_files(&brain_dir, min_mtime, |p| {
        p.file_name().and_then(|n| n.to_str()) == Some("transcript.jsonl")
    });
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
                .map(|u| brain_dir.join(u).join(".system_generated").join("logs").join("transcript.jsonl"))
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
        && let Ok(raw_bytes) = crate::sandbox::read_regular_file_under_anchor(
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
                            pending_human_reason =
                                Some(format!("Antigravity is waiting on user response to `{name}`"));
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
        }
    } else {
        match last_turn {
            LastTurnKind::ToolResult => SessionInterruptState::MidToolLoop {
                tool_name: last_tool_name,
            },
            LastTurnKind::UserPrompt(preview) => SessionInterruptState::PendingUserPromptPersisted {
                prompt_preview: (!preview.is_empty()).then_some(preview),
            },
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

fn build_agy_rebind_argv(
    original_args: &[String],
    sid: &str,
    prompt: Option<&str>,
) -> Vec<String> {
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

    let mut out = strip_prompt_and_resume_flags(
        original_args,
        &value_flags,
        &drop_with_val,
        &drop_bool,
        &[],
    );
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
    dir_fd: &rustix::fd::OwnedFd,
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
fn stage_codex_sqlite_readonly(
    codex_home: &Path,
) -> Result<Option<(tempfile::TempDir, Connection)>> {
    let (anchor, rel) = codex_home_anchor_and_rel(codex_home);

    #[cfg(not(unix))]
    {
        let _ = (anchor, rel);
        anyhow::bail!("refusing unpinned non-Unix Codex goals snapshot under {}", codex_home.display())
    }

    #[cfg(unix)]
    {
        let dir_fd = match crate::sandbox::open_dir_fd_pinned(anchor, rel, false) {
            Ok(fd) => fd,
            Err(_) => return Ok(None),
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

            // Read WAL -> DB -> WAL-header/DB-header & re-stat BOTH to detect any concurrent checkpoint!
            let wal_bytes_1 =
                read_optional_regular_bytes_under_dir_fd(&dir_fd, "goals_1.sqlite-wal", MAX_CAGE_SQLITE_BYTES)?;
            let Some(db_bytes) =
                read_optional_regular_bytes_under_dir_fd(&dir_fd, "goals_1.sqlite", MAX_CAGE_SQLITE_BYTES)?
            else {
                return Ok(None);
            };
            let wal_bytes_2 =
                read_optional_regular_bytes_under_dir_fd(&dir_fd, "goals_1.sqlite-wal", MAX_CAGE_SQLITE_BYTES)?;
            let db_stamp_after = stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
            let wal_stamp_after = stat_regular_stamp_under_dir_fd(&dir_fd, "goals_1.sqlite-wal")?;

            let stamps_stable = db_stamp_after == Some(db_before) && wal_stamp_after == wal_stamp_before;
            let wal_stable = match (&wal_bytes_1, &wal_bytes_2) {
                (None, None) => true,
                (Some(a), Some(b)) => a.len() == b.len() && a.get(..32) == b.get(..32),
                _ => false,
            };
            if !stamps_stable || !wal_stable {
                last_reason = format!("concurrent SQLite checkpoint/write detected on attempt {}", attempt + 1);
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }

            let tmp = crate::sandbox::create_private_tempdir("berth-codex-goals-")?;
            let staged_db = tmp.path().join("goals_1.sqlite");
            crate::sandbox::write_private_file_0600(&staged_db, &db_bytes)?;
            if let Some(ref wb) = wal_bytes_2 {
                crate::sandbox::write_private_file_0600(&tmp.path().join("goals_1.sqlite-wal"), wb)?;
            }
            let conn = Connection::open(&staged_db)?;
            let _ = conn.execute_batch("PRAGMA query_only = ON;");
            // Verify the staged DB + WAL opens cleanly and passes SQLite quick_check!
            match conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0)) {
                Ok(res) if res.eq_ignore_ascii_case("ok") => {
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

fn read_codex_goal_row(codex_home: &Path, thread_id: &str) -> Option<(String, String)> {
    let (_tmp, conn) = stage_codex_sqlite_readonly(codex_home).ok()??;
    conn.query_row(
        "SELECT status, objective FROM thread_goals WHERE thread_id = ?1",
        [thread_id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
    )
    .ok()
}

fn extract_update_goal_status(args: Option<&serde_json::Value>) -> Option<String> {
    let v = args?;
    if let Some(obj) = v.as_object() {
        return obj
            .get("status")
            .and_then(|s| s.as_str())
            .map(String::from);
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
        crate::sandbox::create_private_dir_all_0700(&lock_dir)?;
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
}

fn upsert_goal_row_on_conn(
    dst: &Connection,
    p: &PinnedCodexGoalMergePayload,
) -> Result<()> {
    dst.execute_batch(
        "PRAGMA busy_timeout = 5000;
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
    let res = (|| -> Result<()> {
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
    // Post-commit readback verification: guarantee the expected goal row & status are durably
    // committed before reporting migration success!
    let verified_status: String = dst
        .query_row(
            "SELECT status FROM thread_goals WHERE thread_id = ?1",
            [&p.thread_id],
            |r| r.get(0),
        )
        .with_context(|| format!("post-commit verification failed for thread `{}`", p.thread_id))?;
    if verified_status != p.target_status {
        anyhow::bail!(
            "post-commit status mismatch for thread `{}`: got `{verified_status}`, want `{}`",
            p.thread_id,
            p.target_status
        );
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

    let verify_entries = || -> Result<()> {
        let db_st = statat(&stdin, "goals_1.sqlite", AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| anyhow::anyhow!("statat goals_1.sqlite: {e}"))?;
        if !rustix::fs::FileType::from_raw_mode(db_st.st_mode).is_file() {
            anyhow::bail!("refusing non-regular destination goals_1.sqlite");
        }
        for sidecar in ["goals_1.sqlite-wal", "goals_1.sqlite-shm", "goals_1.sqlite-journal"] {
            match statat(&stdin, sidecar, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) if rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() => {}
                Ok(_) => anyhow::bail!("refusing non-regular destination SQLite sidecar `{sidecar}`"),
                Err(rustix::io::Errno::NOENT) => {}
                Err(e) => anyhow::bail!("statat sidecar `{sidecar}`: {e}"),
            }
        }
        Ok(())
    };
    verify_entries()?;

    // Permanently bind this single-threaded helper's CWD to the verified directory inode!
    rustix::process::fchdir(&stdin)
        .map_err(|e| anyhow::anyhow!("fchdir to kernel-pinned destination .codex dir_fd: {e}"))?;

    let conn = Connection::open_with_flags(
        "goals_1.sqlite",
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    upsert_goal_row_on_conn(&conn, &payload)?;
    verify_entries()?;
    Ok(())
}

/// Merges `payload` into an existing destination `goals_1.sqlite` inside `new_codex_home`.
/// In production (`#[cfg(not(test))]`), ALWAYS spawns `current_exe() __internal-merge-codex-goal`
/// with `Stdio::from(dir_fd)` so SQLite opens relative `"goals_1.sqlite"` inside a kernel-pinned
/// `fchdir(dir_fd)` process with ZERO pathname re-resolution!
#[cfg(unix)]
fn merge_existing_destination_goals_sqlite_pinned(
    new_anchor: &Path,
    new_rel: &[&str],
    new_codex_home: &Path,
    payload: &PinnedCodexGoalMergePayload,
) -> Result<()> {
    let dir_fd = crate::sandbox::open_dir_fd_pinned(new_anchor, new_rel, true)?;
    let has_db = crate::sandbox::verify_regular_or_absent_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
    if !has_db {
        anyhow::bail!("destination goals_1.sqlite vanished before pinned merge");
    }
    for sidecar in ["goals_1.sqlite-wal", "goals_1.sqlite-shm", "goals_1.sqlite-journal"] {
        let _ = crate::sandbox::verify_regular_or_absent_under_dir_fd(&dir_fd, sidecar)?;
    }

    #[cfg(not(test))]
    {
        let _ = new_codex_home;
        let tmp = crate::sandbox::create_private_tempdir("berth-goals-merge-")?;
        let payload_path = tmp.path().join("payload.json");
        let payload_bytes = serde_json::to_vec(payload)?;
        crate::sandbox::write_private_file_0600(&payload_path, &payload_bytes)?;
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
        return Ok(());
    }

    #[cfg(test)]
    {
        // Inside `cargo test --lib`, `current_exe()` is the unit-test harness (not `berth`),
        // so unit tests verify the in-place WAL merge directly while `tests/berth_cli_test.rs`
        // exercises the compiled `berth __internal-merge-codex-goal` `fchdir(stdin)` binary path!
        use std::os::unix::fs::MetadataExt as _;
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
        upsert_goal_row_on_conn(&conn, payload)?;
        drop(dir_fd);
        Ok(())
    }
}

fn migrate_codex_goal_row(
    old_codex_home: &Path,
    new_codex_home: &Path,
    thread_id: &str,
    activate: bool,
    expect_goal_row: bool,
) -> Result<()> {
    // Stage a transactionally consistent snapshot of source `goals_1.sqlite` (+ `-wal`) strictly
    // via pinned `dir_fd` reads into a private `0700`/`0600` host `TempDir` BEFORE opening SQLite!
    let Some((_src_tmp, src)) = stage_codex_sqlite_readonly(old_codex_home)? else {
        if expect_goal_row {
            anyhow::bail!(
                "expected active Codex goal for thread `{thread_id}`, but source {} is absent",
                old_codex_home.join("goals_1.sqlite").display()
            );
        }
        return Ok(());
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
        return Ok(());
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
            if expect_goal_row {
                anyhow::bail!(
                    "expected active Codex goal row for thread `{thread_id}` missing from source goals_1.sqlite"
                );
            }
            return Ok(());
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "read source Codex goal row for thread `{thread_id}` failed: {e}"
            ));
        }
    };
    let (goal_id, objective, old_status, token_budget, tokens_used, time_used, created_ms, updated_ms) = row;
    let target_status = if activate {
        "active".to_string()
    } else {
        old_status
    };
    let payload = PinnedCodexGoalMergePayload {
        thread_id: thread_id.to_string(),
        goal_id,
        objective,
        target_status,
        token_budget,
        tokens_used,
        time_used,
        created_ms,
        updated_ms,
        activate,
    };

    let (new_anchor, new_rel) = codex_home_anchor_and_rel(new_codex_home);
    // Serialize concurrent rebind migrations targeting the exact same shared destination cage home.
    let _mig_lock = GoalsMigrationLock::acquire(new_codex_home)?;

    #[cfg(unix)]
    {
        let dir_fd = crate::sandbox::open_dir_fd_pinned(new_anchor, new_rel, true)?;
        let already_exists =
            crate::sandbox::verify_regular_or_absent_under_dir_fd(&dir_fd, "goals_1.sqlite")?;
        drop(dir_fd);

        if !already_exists {
            // Destination has no `goals_1.sqlite` yet: build a complete single-file DB inside a
            // private `0700`/`0600` TempDir, then publish ATOMICALLY WITHOUT REPLACEMENT via
            // `openat(tmp) + sync_all + linkat(tmp -> goals_1.sqlite) + unlinkat(tmp)` so a live
            // writer can NEVER see an empty/partial DB and `EEXIST` is handled explicitly!
            let dst_tmp = crate::sandbox::create_private_tempdir("berth-codex-goals-dst-")?;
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
            {
                let dst = Connection::open(&staged_dst)?;
                upsert_goal_row_on_conn(&dst, &payload)?;
                let _ = dst.execute_batch("PRAGMA journal_mode = DELETE; VACUUM;");
            }
            let final_bytes = fs::read(&staged_dst)?;
            if crate::sandbox::publish_new_file_atomically_under_cage_dir(
                new_anchor,
                new_rel,
                "goals_1.sqlite",
                &final_bytes,
            )? {
                return Ok(());
            }
            // Explicit `EEXIST` from `linkat` (destination writer created `goals_1.sqlite` first):
            // fall through to the kernel-pinned `fchdir(dir_fd)` SQLite merge!
        }

        merge_existing_destination_goals_sqlite_pinned(new_anchor, new_rel, new_codex_home, &payload)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (new_anchor, new_rel, target_status, goal_id, objective, token_budget, tokens_used, time_used, created_ms, updated_ms);
        anyhow::bail!(
            "refusing unpinned non-Unix destination goals_1.sqlite migration under {}; run inside WSL2 Linux bwrap or macOS Micro-VM",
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
    let f = crate::sandbox::open_regular_file_under_anchor(anchor_home, path).ok()?;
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
    crate::sandbox::write_or_replace_file_under_cage_dir(dst_anchor, &dir_refs, filename, bytes)?;
    Ok(())
}

fn copy_cage_file_anchored(
    src_anchor: &Path,
    src_path: &Path,
    dst_anchor: &Path,
    dst_rel: &Path,
) -> Result<()> {
    let bytes = crate::sandbox::read_regular_file_under_anchor(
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
    use crate::sandbox::prepare_account_cage_home;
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

        let detected = inspect_cage_session("claude", &old_cage.home_dir, &ws, None, &BTreeSet::new());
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

        let detected = inspect_cage_session("claude", tmp.path(), &ws, None, &BTreeSet::new());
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

        let detected = inspect_cage_session("claude", tmp.path(), &ws, None, &BTreeSet::new());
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

        let detected = inspect_cage_session("codex", &old_cage.home_dir, &ws, None, &BTreeSet::new());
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
            format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{tid}\",\"cwd\":{ws_json}}}}}\n"),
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
        assert!(pre_paused.contains(tid));

        let detected = inspect_cage_session("codex", tmp.path(), &ws, None, &pre_paused);
        assert!(matches!(
            detected.state,
            SessionInterruptState::HumanBlockedOrPaused { .. }
        ));
        assert!(!decide_continuation("codex", &detected).should_auto_continue);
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
        let det_stalled = inspect_cage_session("codex", tmp.path(), &ws, None, &BTreeSet::new());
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
        assert!(pre_blocked.contains(tid));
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
        let det_model = inspect_cage_session("codex", tmp.path(), &ws, None, &BTreeSet::new());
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

        let detected = inspect_cage_session("grok", tmp.path(), &ws, None, &BTreeSet::new());
        let dec = decide_continuation("grok", &detected);
        assert!(dec.should_auto_continue);
        assert!(dec.uses_slash_goal_resume);
        assert_eq!(dec.continuation_prompt.as_deref(), Some("/goal resume"));

        let argv = build_rebind_argv("grok", &["-p".into(), "old".into()], Some("sess-g1"), &dec);
        assert_eq!(argv, vec!["--resume", "sess-g1", "-p", "/goal resume"]);

        // Now add pending plan approval -> MUST withhold auto-continue!
        fs::write(sdir.join("plan_mode.json"), r#"{"awaiting_approval":true}"#).unwrap();
        let blocked = inspect_cage_session("grok", tmp.path(), &ws, None, &BTreeSet::new());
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
        let empty = inspect_cage_session("agy", tmp.path(), &ws, None, &BTreeSet::new());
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

        let detected = inspect_cage_session("agy", tmp.path(), &ws, None, &BTreeSet::new());
        assert_eq!(detected.session_id.as_deref(), Some("conv-1"));
        assert!(matches!(
            detected.state,
            SessionInterruptState::ActiveGoal { .. }
        ));
        let dec = decide_continuation("agy", &detected);
        assert!(dec.should_auto_continue);
        assert!(!dec.uses_slash_goal_resume);
        let argv_tui = build_rebind_argv("agy", &["--model".into(), "gemini-3.1-pro".into()], Some("conv-1"), &dec);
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
        fs::write(claude_ws.join("sess-1.jsonl"), r#"{"type":"user","message":{"content":"a"}}"#).unwrap();
        fs::write(claude_ws.join("sess-2.jsonl"), r#"{"type":"user","message":{"content":"b"}}"#).unwrap();
        let det_c = inspect_cage_session("claude", tmp.path(), &ws, Some(now), &BTreeSet::new());
        assert!(det_c.session_id.is_none());
        assert!(matches!(det_c.state, SessionInterruptState::HumanBlockedOrPaused { .. }));

        // 2) Codex: rollout missing `session_meta.payload.cwd` is rejected; two matching rollouts refused!
        let codex_dir = tmp.path().join(".codex/sessions/2026/11/28");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("rollout-no-cwd.jsonl"),
            r#"{"type":"event_msg","payload":{"type":"user_message","message":"hi"}}"#,
        )
        .unwrap();
        let det_nocwd = inspect_cage_session("codex", tmp.path(), &ws, Some(now), &BTreeSet::new());
        assert!(det_nocwd.session_id.is_none());
        assert!(matches!(det_nocwd.state, SessionInterruptState::Turn1Unpersisted));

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
        let det_ambig = inspect_cage_session("codex", tmp.path(), &ws, Some(now), &BTreeSet::new());
        assert!(det_ambig.session_id.is_none());
        assert!(matches!(det_ambig.state, SessionInterruptState::HumanBlockedOrPaused { .. }));

        // 3) AGY: two concurrent conversations -> refuse ambiguous migration!
        let conv_dir = tmp.path().join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&conv_dir).unwrap();
        fs::write(conv_dir.join("c1.db"), b"1").unwrap();
        fs::write(conv_dir.join("c2.db"), b"2").unwrap();
        let det_agy = inspect_cage_session("agy", tmp.path(), &ws, Some(now), &BTreeSet::new());
        assert!(det_agy.session_id.is_none());
        assert!(matches!(det_agy.state, SessionInterruptState::HumanBlockedOrPaused { .. }));

        // 4) Grok: two concurrent conversations modified in launch window -> refuse ambiguous migration!
        let grok_a = tmp.path().join(".grok/sessions/%2Fworkspace/grok-sess-a");
        let grok_b = tmp.path().join(".grok/sessions/%2Fworkspace/grok-sess-b");
        fs::create_dir_all(&grok_a).unwrap();
        fs::create_dir_all(&grok_b).unwrap();
        fs::write(grok_a.join("updates.jsonl"), "{}\n").unwrap();
        fs::write(grok_b.join("updates.jsonl"), "{}\n").unwrap();
        let det_grok = inspect_cage_session("grok", tmp.path(), &ws, Some(now), &BTreeSet::new());
        assert!(det_grok.session_id.is_none());
        assert!(matches!(det_grok.state, SessionInterruptState::HumanBlockedOrPaused { .. }));
    }

    #[test]
    fn grok_zero_own_updates_with_active_sibling_never_copies_sibling() {
        let tmp = TempDir::new().unwrap();
        let ws = PathBuf::from("/workspace");
        let now = SystemTime::now();

        // Case A: Pre-existing sibling updates in the shared cage while our brand-new launch
        // persisted ZERO updates -> excluded by pre_launch_session_ids -> Turn1Unpersisted!
        let sib_dir = tmp.path().join(".grok/sessions/%2Fworkspace/grok-sibling-existing");
        fs::create_dir_all(&sib_dir).unwrap();
        fs::write(sib_dir.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
        fs::write(sib_dir.join("updates.jsonl"), "{\"msg\":\"sibling secret\"}\n").unwrap();
        let pre_ids = snapshot_grok_session_ids(tmp.path());
        assert!(pre_ids.contains("grok-sibling-existing"));

        let ev_existing = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: None,
            pre_launch_session_ids: pre_ids.clone(),
            sibling_launch_overlapped: false,
        };
        let det_a = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &BTreeSet::new(),
            &ev_existing,
        );
        assert!(det_a.session_id.is_none(), "pre-existing active sibling must NEVER be selected");
        assert_eq!(det_a.state, SessionInterruptState::Turn1Unpersisted);

        // Case B: Brand-new concurrent sibling creates ONE new conversation in the shared cage
        // while our own interactive launch persisted ZERO updates -> overlapped sibling guard
        // MUST refuse automatic copy!
        let new_sib = tmp.path().join(".grok/sessions/%2Fworkspace/grok-sibling-new");
        fs::create_dir_all(&new_sib).unwrap();
        fs::write(new_sib.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
        fs::write(new_sib.join("updates.jsonl"), "{\"msg\":\"sibling new work\"}\n").unwrap();
        let ev_overlapped = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: None,
            pre_launch_session_ids: pre_ids.clone(),
            sibling_launch_overlapped: true,
        };
        let det_b = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &BTreeSet::new(),
            &ev_overlapped,
        );
        assert!(det_b.session_id.is_none(), "overlapping newly-created sibling must NEVER be copied");
        assert!(matches!(det_b.state, SessionInterruptState::HumanBlockedOrPaused { .. }));

        // Case C: Non-interactive launch with `-p "my unique prompt"` sees only sibling's
        // unrelated updates -> prompt ownership mismatch -> Turn1Unpersisted (NEVER copies sibling)!
        let ev_prompt_mismatch = GrokLaunchEvidence {
            explicit_resume_id: None,
            expected_prompt: Some("my unique prompt".into()),
            pre_launch_session_ids: pre_ids.clone(),
            sibling_launch_overlapped: true,
        };
        let det_c = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &BTreeSet::new(),
            &ev_prompt_mismatch,
        );
        assert!(det_c.session_id.is_none());
        assert_eq!(det_c.state, SessionInterruptState::Turn1Unpersisted);

        // Case D: Explicit `--resume my-own-id` while only sibling updated -> NEVER copies sibling!
        let ev_resume = GrokLaunchEvidence {
            explicit_resume_id: Some("my-own-id".into()),
            expected_prompt: None,
            pre_launch_session_ids: pre_ids.clone(),
            sibling_launch_overlapped: true,
        };
        let det_d = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &BTreeSet::new(),
            &ev_resume,
        );
        assert!(det_d.session_id.is_none());
        assert_eq!(det_d.state, SessionInterruptState::Turn1Unpersisted);

        // Case E: Own launch persists matching prompt -> cleanly selected even with sibling present!
        let own_dir = tmp.path().join(".grok/sessions/%2Fworkspace/grok-own-sess");
        fs::create_dir_all(&own_dir).unwrap();
        fs::write(own_dir.join("summary.json"), r#"{"cwd":"/workspace"}"#).unwrap();
        fs::write(
            own_dir.join("updates.jsonl"),
            "{\"method\":\"session/update\",\"params\":{\"update\":{\"sessionUpdate\":\"user_message_chunk\",\"content\":{\"text\":\"my unique prompt\"}}}}\n",
        )
        .unwrap();
        let det_e = inspect_cage_session_with_evidence(
            "grok",
            tmp.path(),
            &ws,
            Some(now),
            &BTreeSet::new(),
            &ev_prompt_mismatch,
        );
        assert_eq!(det_e.session_id.as_deref(), Some("grok-own-sess"));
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
        live_writer.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;").unwrap();

        let o1 = old1.clone();
        let o2 = old2.clone();
        let d1 = dst.clone();
        let d2 = dst.clone();
        let h1 = std::thread::spawn(move || migrate_codex_goal_row(&o1, &d1, "thread-rebind-1", true, true));
        let h2 = std::thread::spawn(move || migrate_codex_goal_row(&o2, &d2, "thread-rebind-2", true, true));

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
        migrate_codex_goal_row(&old1, &fresh_dst, "thread-rebind-1", true, true).unwrap();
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
            migrate_codex_goal_row(&corrupt_src, &fresh_dst, "thread-rebind-1", true, false).is_err(),
            "corrupt source goals_1.sqlite must fail loudly rather than silently dropping goal"
        );

        // Missing expected active goal row MUST return Err!
        assert!(
            migrate_codex_goal_row(&old1, &fresh_dst, "thread-missing-active", true, true).is_err(),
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
            migrate_codex_goal_row(&old1, &sym_dst, "thread-rebind-1", true, true).is_err(),
            "symlinked destination goals_1.sqlite-wal must fail closed"
        );
    }
}
