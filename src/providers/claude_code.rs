//! Claude Code provider — reads/writes JSONL sessions under `~/.claude/projects/`.
//!
//! Session files: `<project-key>/<session-id>.jsonl`
//! Resume command: `claude --resume <session-id>`
//!
//! ## JSONL format
//!
//! Each line is a JSON object with a `type` field:
//! - `"user"` / `"assistant"` — conversational messages (extracted).
//! - `"file-history-snapshot"` / `"summary"` — non-conversational (skipped).
//!
//! Conversational entries carry:
//! - `message.role` / `message.content` / `message.model`
//! - Top-level `cwd`, `sessionId`, `version`, `gitBranch`, `timestamp`
//! - `message.content` may be a string or array of content blocks.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::Context;
use tracing::{debug, info, trace, warn};

use crate::discovery::DetectionResult;
use crate::ir::SessionIr;
use crate::model::{
    CanonicalMessage, CanonicalSession, MessageRole, ToolCall, ToolResult, normalize_role,
    parse_timestamp, reindex_messages, truncate_title,
};
use crate::providers::{
    Provider, SessionListing, StructuredWrite, WriteOptions, WrittenSession, read_dir_reporting,
    store_evidence,
};

/// Claude Code provider implementation.
pub struct ClaudeCode;

/// Derive Claude Code's project directory key from a workspace path.
///
/// Reverse-engineered from real Claude Code installations: every non-alphanumeric
/// character is replaced by `-` while alphanumeric characters (including case)
/// are preserved.
///
/// Examples:
/// - `/data/projects/cross_agent_session_resumer` -> `-data-projects-cross-agent-session-resumer`
/// - `/data/projects/jeffreys-skills.md` -> `-data-projects-jeffreys-skills-md`
pub fn project_dir_key(workspace: &Path) -> String {
    workspace
        .to_string_lossy()
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect()
}

impl ClaudeCode {
    /// Root directory for Claude Code sessions, in precedence order:
    ///
    /// 1. `CLAUDE_HOME` — ags's own override. It aims ags at one tree without
    ///    disturbing the Claude Code the rest of the shell talks to, so it wins
    ///    over the ambient setting; the test harness and `scripts/` rely on that.
    /// 2. `CLAUDE_CONFIG_DIR` — the variable Claude Code itself honours to
    ///    relocate `~/.claude`. Verified against Claude Code 2.1.220: with it
    ///    set, the CLI writes its transcripts to `<dir>/projects/<key>/`, which
    ///    is exactly the tree this provider reads and writes.
    /// 3. `~/.claude`.
    ///
    /// An empty value counts as unset, matching Claude Code, which falls back to
    /// `~/.claude` when `CLAUDE_CONFIG_DIR` is set but empty.
    pub fn home_dir() -> Option<PathBuf> {
        for key in ["CLAUDE_HOME", "CLAUDE_CONFIG_DIR"] {
            if let Some(value) = std::env::var_os(key)
                && let Some(resolved) =
                    crate::vm::host_session_store::resolve_provider_env_path(value)
            {
                return Some(resolved);
            }
        }
        dirs::home_dir().map(|h| h.join(".claude"))
    }

    /// Projects directory where session files live.
    fn projects_dir() -> Option<PathBuf> {
        Self::home_dir().map(|h| h.join("projects"))
    }

    /// Lists sessions inside an explicit Claude home directory (e.g. a Berth Sandbox cage home)
    /// without mutating process environment variables, refusing symlinks at every directory/file level.
    pub fn list_sessions_in_home(claude_home: &Path) -> SessionListing {
        let mut listing = SessionListing::default();
        if std::fs::symlink_metadata(claude_home)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            return listing;
        }
        let projects_dir = claude_home.join("projects");
        if std::fs::symlink_metadata(&projects_dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            return listing;
        }
        for project_entry in read_dir_reporting(&projects_dir, &mut listing.unreadable) {
            let project_path = project_entry.path();
            if std::fs::symlink_metadata(&project_path)
                .map(|m| m.file_type().is_symlink() || !m.is_dir())
                .unwrap_or(true)
            {
                continue;
            }
            for session_entry in read_dir_reporting(&project_path, &mut listing.unreadable) {
                let path = session_entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                    continue;
                }
                if std::fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_symlink() || !m.is_file())
                    .unwrap_or(true)
                {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Ok(file) = crate::cage_fs::open_regular_file_under_anchor(claude_home, &path)
                else {
                    continue;
                };
                let session_id =
                    claude_session_id_hint_from_file(file).unwrap_or_else(|| stem.to_string());
                if session_id.trim().is_empty() {
                    continue;
                }
                listing.sessions.push((session_id, path));
            }
        }
        listing
    }

    /// Writes a canonical session strictly inside a Berth Sandbox cage home using kernel-pinned
    /// `dir_fd` (`openat`/`mkdirat`/`O_DIRECTORY|O_NOFOLLOW` + `O_CREAT|O_EXCL|O_NOFOLLOW`) so
    /// no symlink in `.claude/projects/<key>` can ever redirect host writes outside the cage!
    pub fn write_session_to_cage_home(
        &self,
        cage_home_dir: &Path,
        session: &CanonicalSession,
        opts: &WriteOptions,
    ) -> anyhow::Result<WrittenSession> {
        let workspace_str = session.workspace.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "missing target workspace path (pass `--workspace <DIR>` instead of defaulting to /tmp)"
            )
        })?;
        self.write_session_inner(
            ClaudeWriteTarget::CageHome(cage_home_dir),
            workspace_str,
            session,
            opts,
        )
    }

    /// Writes a canonical session directly into an explicit Claude home directory
    /// (such as a Berth Sandbox cage home), refusing symlinks to prevent confused-deputy writes.
    pub fn write_session_to_home(
        &self,
        claude_home: &Path,
        session: &CanonicalSession,
        opts: &WriteOptions,
    ) -> anyhow::Result<WrittenSession> {
        if let Ok(meta) = std::fs::symlink_metadata(claude_home) {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to write Claude session through symlinked home {}",
                    claude_home.display()
                );
            }
        } else {
            crate::pipeline::create_private_dir_all(claude_home)?;
        }
        let projects_dir = claude_home.join("projects");
        if let Ok(meta) = std::fs::symlink_metadata(&projects_dir) {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to write Claude session through symlinked projects dir {}",
                    projects_dir.display()
                );
            }
        }
        let workspace_str = session.workspace.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "missing target workspace path (pass `--workspace <DIR>` instead of defaulting to /tmp)"
            )
        })?;
        if !opts.force {
            self.write_session_inner(
                ClaudeWriteTarget::ProviderHome(claude_home),
                workspace_str,
                session,
                opts,
            )
        } else {
            self.write_session_into_projects_dir(&projects_dir, workspace_str, session, opts)
        }
    }

    fn write_session_into_projects_dir(
        &self,
        projects_dir: &Path,
        workspace_str: &Path,
        session: &CanonicalSession,
        opts: &WriteOptions,
    ) -> anyhow::Result<WrittenSession> {
        self.write_session_inner(
            ClaudeWriteTarget::ProjectsDir(projects_dir),
            workspace_str,
            session,
            opts,
        )
    }

    fn write_session_inner(
        &self,
        target: ClaudeWriteTarget<'_>,
        workspace_str: &Path,
        session: &CanonicalSession,
        opts: &WriteOptions,
    ) -> anyhow::Result<WrittenSession> {
        let target_session_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now();
        let now_iso = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let dir_key = project_dir_key(workspace_str);
        let filename = format!("{target_session_id}.jsonl");

        let mut lines: Vec<String> = Vec::with_capacity(session.messages.len());
        let mut prev_uuid: Option<String> = None;

        for msg in &session.messages {
            let entry_uuid = uuid::Uuid::new_v4().to_string();
            let msg_ts = msg
                .timestamp
                .map(|ts| {
                    chrono::DateTime::from_timestamp_millis(ts)
                        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                        .unwrap_or_else(|| now_iso.clone())
                })
                .unwrap_or_else(|| now_iso.clone());

            let entry_type = claude_entry_type(&msg.role);
            let inner_msg = build_inner_message(msg, session.model_name.as_deref(), entry_type);

            let parent_uuid_val = match &prev_uuid {
                Some(u) => serde_json::Value::String(u.clone()),
                None => serde_json::Value::Null,
            };
            let entry = serde_json::json!({
                "parentUuid": parent_uuid_val,
                "isSidechain": false,
                "userType": "external",
                "cwd": workspace_str.to_string_lossy(),
                "sessionId": target_session_id,
                "version": "berth",
                "gitBranch": "main",
                "type": entry_type,
                "message": inner_msg,
                "uuid": entry_uuid,
                "timestamp": msg_ts,
            });
            lines.push(serde_json::to_string(&entry)?);
            prev_uuid = Some(entry_uuid);
        }

        if let Some(native_name) = crate::model::native_name_from_metadata(&session.metadata) {
            let title_entry = serde_json::json!({
                "type": "ai-title",
                "sessionId": target_session_id,
                "aiTitle": native_name,
            });
            lines.push(serde_json::to_string(&title_entry)?);
        }

        let mut content = lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        let content_bytes = content.into_bytes();

        match target {
            ClaudeWriteTarget::CageHome(cage_home_dir) => {
                let target_path = crate::cage_fs::write_new_file_under_cage_dir(
                    cage_home_dir,
                    &[".claude", "projects", &dir_key],
                    &filename,
                    &content_bytes,
                )?;
                Ok(WrittenSession {
                    paths: vec![target_path],
                    session_id: target_session_id.clone(),
                    resume_command: self.resume_command(&target_session_id),
                    backups: Vec::new(),
                    warnings: Vec::new(),
                })
            }
            ClaudeWriteTarget::ProviderHome(claude_home_dir) => {
                let target_path = crate::cage_fs::write_new_file_under_cage_dir(
                    claude_home_dir,
                    &["projects", &dir_key],
                    &filename,
                    &content_bytes,
                )?;
                Ok(WrittenSession {
                    paths: vec![target_path],
                    session_id: target_session_id.clone(),
                    resume_command: self.resume_command(&target_session_id),
                    backups: Vec::new(),
                    warnings: Vec::new(),
                })
            }
            ClaudeWriteTarget::ProjectsDir(projects_dir) => {
                let target_path = projects_dir.join(&dir_key).join(&filename);
                let outcome = crate::pipeline::atomic_write(
                    &target_path,
                    &content_bytes,
                    opts.force,
                    self.slug(),
                )?;
                Ok(WrittenSession {
                    paths: vec![outcome.target_path.clone()],
                    session_id: target_session_id.clone(),
                    resume_command: self.resume_command(&target_session_id),
                    backups: outcome.displaced().into_iter().collect(),
                    warnings: Vec::new(),
                })
            }
        }
    }
}

enum ClaudeWriteTarget<'a> {
    CageHome(&'a Path),
    ProviderHome(&'a Path),
    ProjectsDir(&'a Path),
}

impl Provider for ClaudeCode {
    fn name(&self) -> &str {
        "Claude Code"
    }

    fn slug(&self) -> &str {
        "claude-code"
    }

    fn cli_alias(&self) -> &str {
        "cc"
    }

    fn detect(&self) -> DetectionResult {
        let mut evidence = Vec::new();
        let mut installed = false;

        // Check for binary in PATH.
        if which::which("claude").is_ok() {
            evidence.push("claude binary found in PATH".to_string());
            installed = true;
        }

        // Check for config directory.
        if let Some(home) = Self::home_dir()
            && home.is_dir()
        {
            evidence.push(format!("{} exists", home.display()));
            installed = true;
        }

        // Detection above is satisfied by the binary or by `~/.claude`;
        // neither implies `~/.claude/projects`, which is the only directory
        // `list` reads.
        if installed && let Some(projects) = Self::projects_dir() {
            evidence.push(store_evidence(&projects));
        }

        trace!(provider = "claude-code", ?evidence, installed, "detection");
        DetectionResult {
            installed,
            version: None,
            evidence,
        }
    }

    fn session_roots(&self) -> Vec<PathBuf> {
        match Self::projects_dir() {
            Some(dir) if dir.is_dir() => vec![dir],
            _ => vec![],
        }
    }

    fn list_sessions(&self) -> Option<SessionListing> {
        let projects_dir = Self::projects_dir()?;

        // No `is_dir()` guard. It answers `false` for a directory that exists
        // and cannot be read *and* for one that is not there, and this method
        // has to tell those apart — `read_dir_reporting` is where that
        // distinction lives.
        let mut listing = SessionListing::default();
        for project_entry in read_dir_reporting(&projects_dir, &mut listing.unreadable) {
            let project_path = project_entry.path();
            if !project_path.is_dir() {
                continue;
            }

            for session_entry in read_dir_reporting(&project_path, &mut listing.unreadable) {
                let path = session_entry.path();
                if !self.is_session_path(&path) || !path.is_file() {
                    continue;
                }

                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let session_id = claude_session_id_hint(&path).unwrap_or_else(|| stem.to_string());
                if session_id.trim().is_empty() {
                    continue;
                }
                listing.sessions.push((session_id, path));
            }
        }

        Some(listing)
    }

    /// Claude Code writes one `<session-id>.jsonl` per session under
    /// `projects/<project-key>/`, and that directory is not exclusively its
    /// own: on the corpus machine `projects/` holds 596 files that are not
    /// transcripts, all of them `.md` notes under a per-project `memory/`
    /// subdirectory written by tooling layered on top of Claude Code. The
    /// extension is what keeps them out, and it is the rule this reader has
    /// always applied — stated here so the walk cannot quietly widen to
    /// "every file under a session root", which is what it does by default.
    fn is_session_path(&self, path: &Path) -> bool {
        path.extension().and_then(|e| e.to_str()) == Some("jsonl")
    }

    fn owns_session(&self, session_id: &str) -> Option<PathBuf> {
        let projects_dir = Self::projects_dir()?;
        if !projects_dir.is_dir() {
            return None;
        }
        // Scan project directories for a file matching <session-id>.jsonl
        let target_filename = format!("{session_id}.jsonl");
        for entry in std::fs::read_dir(&projects_dir).ok()?.flatten() {
            if entry.file_type().ok()?.is_dir() {
                let candidate = entry.path().join(&target_filename);
                if candidate.is_file() {
                    debug!(path = %candidate.display(), "found Claude Code session");
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn read_session(&self, path: &Path) -> anyhow::Result<CanonicalSession> {
        debug!(path = %path.display(), "reading Claude Code session");

        let file = std::fs::File::open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        let reader = BufReader::new(file);

        // Session-level metadata extracted from the first relevant entry.
        let mut session_id: Option<String> = None;
        let mut workspace: Option<PathBuf> = None;
        let mut git_branch: Option<String> = None;
        let mut version: Option<String> = None;
        // Provider-native display names. `/rename` appends `custom-title` entries
        // (highest priority); the harness auto-generates `ai-title` entries as a
        // fallback; classic transcripts carry `summary` entries. Later entries
        // supersede earlier ones, so we keep the last seen of each.
        let mut custom_title: Option<String> = None;
        let mut ai_title: Option<String> = None;
        let mut away_summary_title: Option<String> = None;
        let mut summary_title: Option<String> = None;
        let mut first_user_title: Option<String> = None;
        let mut started_at: Option<i64> = None;
        let mut ended_at: Option<i64> = None;
        let mut whole_file_model_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        let mut messages: Vec<CanonicalMessage> = Vec::new();
        let mut seen_post_uuids: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut pending_anchor_uuid: Option<String> = None;
        let mut pending_preserved: Vec<CanonicalMessage> = Vec::new();
        let mut line_num: usize = 0;
        let mut skipped: usize = 0;

        for line_result in reader.lines() {
            line_num += 1;

            let line = match line_result {
                Ok(l) => l,
                Err(e) => {
                    warn!(line = line_num, error = %e, "skipping unreadable line");
                    skipped += 1;
                    continue;
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let entry: serde_json::Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    warn!(line = line_num, error = %e, "skipping malformed JSON line");
                    skipped += 1;
                    continue;
                }
            };

            // Extract session-level metadata from first entry that has them.
            if session_id.is_none()
                && let Some(sid) = entry.get("sessionId").and_then(|v| v.as_str())
            {
                session_id = Some(sid.to_string());
            }
            if workspace.is_none()
                && let Some(cwd) = entry.get("cwd").and_then(|v| v.as_str())
            {
                workspace = Some(PathBuf::from(cwd));
            }
            if git_branch.is_none()
                && let Some(gb) = entry.get("gitBranch").and_then(|v| v.as_str())
                && gb != "HEAD"
            {
                git_branch = Some(gb.to_string());
            }
            if version.is_none()
                && let Some(v) = entry.get("version").and_then(|v| v.as_str())
            {
                version = Some(v.to_string());
            }

            // Filter: only extract user/assistant conversational messages.
            let entry_type = entry.get("type").and_then(|v| v.as_str());

            // Capture the provider-native session name from title-metadata
            // entries (kept even though they are non-conversational).
            match entry_type {
                Some("custom-title") => {
                    if let Some(t) = entry.get("customTitle").and_then(|v| v.as_str()) {
                        custom_title = Some(t.to_string());
                    }
                }
                Some("ai-title") => {
                    if let Some(t) = entry.get("aiTitle").and_then(|v| v.as_str()) {
                        ai_title = Some(t.to_string());
                    }
                }
                Some("system")
                    if entry.get("subtype").and_then(|v| v.as_str()) == Some("away_summary") =>
                {
                    if let Some(t) = entry
                        .get("content")
                        .and_then(|v| v.as_str())
                        .or_else(|| entry.get("summary").and_then(|v| v.as_str()))
                    {
                        let first_line = t.lines().next().unwrap_or(t).trim();
                        if !first_line.is_empty() {
                            away_summary_title = Some(truncate_title(first_line, 120));
                        }
                    }
                }
                Some("system")
                    if entry.get("subtype").and_then(|v| v.as_str())
                        == Some("compact_boundary") =>
                {
                    // Flush any preserved messages whose prior anchor never appeared before
                    // partitioning for this newer compaction boundary.
                    if !pending_preserved.is_empty() {
                        messages.append(&mut pending_preserved);
                    }
                    pending_anchor_uuid = None;

                    let preserved_uuids: std::collections::HashSet<String> = entry
                        .pointer("/compactMetadata/preservedMessages/allUuids")
                        .or_else(|| entry.pointer("/compactMetadata/preservedMessages/uuids"))
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();

                    let anchor_uuid: Option<String> = entry
                        .pointer("/compactMetadata/preservedMessages/anchorUuid")
                        .or_else(|| entry.pointer("/compactMetadata/preservedSegment/anchorUuid"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);

                    let preserved: Vec<CanonicalMessage> = if preserved_uuids.is_empty() {
                        Vec::new()
                    } else {
                        messages
                            .drain(..)
                            .filter(|m| {
                                m.extra
                                    .get("uuid")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|u| preserved_uuids.contains(u))
                            })
                            .collect()
                    };
                    messages.clear();
                    seen_post_uuids.clear();
                    for m in &preserved {
                        if let Some(u) = m
                            .extra
                            .get("uuid")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            seen_post_uuids.insert(u.to_string());
                        }
                    }

                    if anchor_uuid
                        .as_deref()
                        .is_some_and(|a| !seen_post_uuids.contains(a))
                        && !preserved.is_empty()
                    {
                        pending_anchor_uuid = anchor_uuid;
                        pending_preserved = preserved;
                    } else {
                        messages = preserved;
                    }
                    continue;
                }
                Some("summary") => {
                    if let Some(t) = entry.get("summary").and_then(|v| v.as_str()) {
                        summary_title = Some(t.to_string());
                    }
                }
                _ => {}
            }

            let is_conversational = matches!(entry_type, Some("user") | Some("assistant"));
            if !is_conversational {
                trace!(
                    line = line_num,
                    ?entry_type,
                    "skipping non-conversational entry"
                );
                continue;
            }

            if entry.get("isSidechain").and_then(|v| v.as_bool()) == Some(true) {
                trace!(line = line_num, "skipping sidechain conversational entry");
                continue;
            }

            // Extract role from message.role → top-level type.
            let role_str = entry
                .pointer("/message/role")
                .and_then(|v| v.as_str())
                .or(entry_type)
                .unwrap_or("user");
            let role = normalize_role(role_str);

            // Extract content from message.content → top-level content.
            let content_value = entry
                .pointer("/message/content")
                .or_else(|| entry.get("content"));
            let content = claude_extract_text_content(content_value);
            let tool_calls = extract_tool_calls(content_value);
            let tool_results = extract_tool_results(content_value);

            // Skip messages that have neither text nor tool payloads.
            if content.trim().is_empty() && tool_calls.is_empty() && tool_results.is_empty() {
                trace!(line = line_num, "skipping empty content message");
                continue;
            }

            // Extract timestamp.
            let ts_value = entry
                .get("timestamp")
                .or_else(|| entry.pointer("/message/timestamp"));
            let timestamp = ts_value.and_then(parse_timestamp);

            // Track start/end times across the whole file.
            if let Some(ts) = timestamp {
                started_at = Some(started_at.map_or(ts, |s: i64| s.min(ts)));
                ended_at = Some(ended_at.map_or(ts, |e: i64| e.max(ts)));
            }

            // Capture original topic title from the first non-sidechain user message
            // before any compaction reset replaces messages[0] with a compact summary.
            if first_user_title.is_none() && role == MessageRole::User {
                let candidate = truncate_title(&content, 100);
                if !candidate.is_empty() {
                    first_user_title = Some(candidate);
                }
            }

            // Deduplicate any replayed message UUID within the current epoch so
            // duplicate tool_use.id blocks cannot be emitted.
            let entry_uuid = entry
                .get("uuid")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            if let Some(ref uuid) = entry_uuid
                && !seen_post_uuids.insert(uuid.clone())
            {
                trace!(line = line_num, %uuid, "skipping duplicate message uuid");
                continue;
            }

            // Extract model name (author).
            let model = entry
                .pointer("/message/model")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(ref m) = model {
                *whole_file_model_counts.entry(m.clone()).or_insert(0) += 1;
            }

            messages.push(CanonicalMessage {
                idx: 0, // Re-indexed below.
                role,
                content,
                timestamp,
                author: model,
                tool_calls,
                tool_results,
                extra: entry,
            });

            if entry_uuid.is_some() && pending_anchor_uuid == entry_uuid {
                messages.append(&mut pending_preserved);
                pending_anchor_uuid = None;
            }
        }

        if !pending_preserved.is_empty() {
            messages.append(&mut pending_preserved);
        }

        reindex_messages(&mut messages);

        // Derive session ID from filename if not found in content.
        let session_id = session_id.unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string()
        });

        // Derive title from first non-sidechain user message (preserved across compactions),
        // falling back to the first kept user message.
        let title = first_user_title.or_else(|| {
            messages
                .iter()
                .find(|m| m.role == MessageRole::User)
                .map(|m| truncate_title(&m.content, 100))
        });

        // Most common model name in the active post-compaction window, falling back
        // to whole-file counts if the active window carries no explicit model.
        let mut active_model_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for msg in &messages {
            if let Some(ref m) = msg.author {
                *active_model_counts.entry(m.clone()).or_insert(0) += 1;
            }
        }
        let model_name = active_model_counts
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .or_else(|| {
                whole_file_model_counts
                    .into_iter()
                    .max_by_key(|(_, count)| *count)
            })
            .map(|(name, _)| name);

        // Build metadata.
        let mut metadata = serde_json::Map::new();
        metadata.insert(
            "source".into(),
            serde_json::Value::String("claude_code".to_string()),
        );
        if let Some(ref gb) = git_branch {
            metadata.insert("gitBranch".into(), serde_json::Value::String(gb.clone()));
        }
        if let Some(ref v) = version {
            metadata.insert("claudeVersion".into(), serde_json::Value::String(v.clone()));
        }
        // Provider-native display name: user `/rename` wins, then auto-generated
        // `ai-title`, then Claude 2.1 `away_summary` recap, then classic `summary`.
        let native_name = custom_title
            .or(ai_title)
            .or(away_summary_title)
            .or(summary_title)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(name) = native_name {
            metadata.insert(
                crate::model::NATIVE_NAME_META_KEY.into(),
                serde_json::Value::String(name),
            );
        }

        debug!(
            session_id,
            messages = messages.len(),
            skipped,
            "Claude Code session parsed"
        );

        Ok(CanonicalSession {
            session_id,
            provider_slug: "claude-code".to_string(),
            workspace,
            title,
            started_at,
            ended_at,
            messages,
            metadata: serde_json::Value::Object(metadata),
            source_path: path.to_path_buf(),
            model_name,
        })
    }

    fn write_session(
        &self,
        session: &CanonicalSession,
        opts: &WriteOptions,
    ) -> anyhow::Result<WrittenSession> {
        let target_session_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now();
        let now_iso = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        // Determine the project directory key from workspace.
        let workspace_str = session
            .workspace
            .as_deref()
            .unwrap_or(std::path::Path::new("/tmp"));
        let dir_key = project_dir_key(workspace_str);

        let projects_dir = Self::projects_dir()
            .ok_or_else(|| anyhow::anyhow!("cannot determine Claude Code projects directory"))?;
        let target_dir = projects_dir.join(&dir_key);
        let target_path = target_dir.join(format!("{target_session_id}.jsonl"));

        debug!(
            target_session_id,
            target_path = %target_path.display(),
            "writing Claude Code session"
        );

        // Build JSONL content: one line per message.
        let mut lines: Vec<String> = Vec::with_capacity(session.messages.len());
        let mut prev_uuid: Option<String> = None;

        for msg in &session.messages {
            let entry_uuid = uuid::Uuid::new_v4().to_string();
            let msg_ts = msg
                .timestamp
                .map(|ts| {
                    chrono::DateTime::from_timestamp_millis(ts)
                        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                        .unwrap_or_else(|| now_iso.clone())
                })
                .unwrap_or_else(|| now_iso.clone());

            let entry_type = claude_entry_type(&msg.role);
            let inner_msg = build_inner_message(msg, session.model_name.as_deref(), entry_type);

            // Build the full JSONL entry.
            let parent_uuid_val = match &prev_uuid {
                Some(u) => serde_json::Value::String(u.clone()),
                None => serde_json::Value::Null,
            };
            let entry = serde_json::json!({
                "parentUuid": parent_uuid_val,
                "isSidechain": false,
                "userType": "external",
                "cwd": workspace_str.to_string_lossy(),
                "sessionId": target_session_id,
                "version": "ags",
                "gitBranch": "main",
                "type": entry_type,
                "message": inner_msg,
                "uuid": entry_uuid,
                "timestamp": msg_ts,
            });

            lines.push(serde_json::to_string(&entry)?);
            prev_uuid = Some(entry_uuid);
        }

        if let Some(native_name) = crate::model::native_name_from_metadata(&session.metadata) {
            let title_entry = serde_json::json!({
                "type": "ai-title",
                "sessionId": target_session_id,
                "aiTitle": native_name,
            });
            lines.push(serde_json::to_string(&title_entry)?);
        }

        // Terminate the final line with a newline. Claude Code appends new turns
        // to this file on resume; without a trailing newline its first appended
        // record is concatenated onto ags's last line, corrupting it.
        let mut content = lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        let content_bytes = content.into_bytes();

        // Use atomic write.
        let outcome =
            crate::pipeline::atomic_write(&target_path, &content_bytes, opts.force, self.slug())?;

        info!(
            target_session_id,
            path = %outcome.target_path.display(),
            messages = session.messages.len(),
            "Claude Code session written"
        );

        Ok(WrittenSession {
            paths: vec![outcome.target_path.clone()],
            session_id: target_session_id.clone(),
            resume_command: self.resume_command(&target_session_id),
            backups: outcome.displaced().into_iter().collect(),
            warnings: Vec::new(),
        })
    }

    fn resume_command(&self, session_id: &str) -> String {
        format!("claude --resume {session_id}")
    }

    /// Claude Code is on the high-fidelity track; see [`super::claude_code_ir`].
    fn read_session_ir(&self, path: &Path) -> anyhow::Result<Option<SessionIr>> {
        super::claude_code_ir::read(path).map(Some)
    }

    fn supports_structured_read(&self) -> bool {
        true
    }

    fn supports_structured_write(&self) -> bool {
        true
    }

    /// Write the structured IR as a native transcript; see
    /// [`super::claude_code_ir_write`].
    ///
    /// Placement, naming and the atomic write are the flat writer's, unchanged
    /// — the only thing this path does differently is what goes *in* the file.
    /// `Ok(None)` when the replay is empty, so the caller falls back to the flat
    /// projection rather than writing a transcript with no conversation in it.
    fn write_session_ir(
        &self,
        ir: &SessionIr,
        opts: &WriteOptions,
        budget: &crate::budget::ContextBudget,
    ) -> anyhow::Result<Option<StructuredWrite>> {
        let target_session_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now();
        let Some(rendered) =
            super::claude_code_ir_write::render(ir, &target_session_id, now, budget)
        else {
            debug!("structured Claude Code write skipped: the replay is empty");
            return Ok(None);
        };

        let workspace = ir
            .workspace
            .cwd
            .as_deref()
            .unwrap_or(std::path::Path::new("/tmp"));
        let projects_dir = Self::projects_dir()
            .ok_or_else(|| anyhow::anyhow!("cannot determine Claude Code projects directory"))?;
        let target_path = projects_dir
            .join(project_dir_key(workspace))
            .join(format!("{target_session_id}.jsonl"));

        debug!(
            target_session_id,
            target_path = %target_path.display(),
            records = rendered.lines.len(),
            "writing structured Claude Code session"
        );

        // Claude Code appends new turns to this file on resume; without a
        // trailing newline its first appended record is concatenated onto
        // ags's last line, corrupting it.
        let mut content = rendered.lines.join("\n");
        content.push('\n');
        let outcome = crate::pipeline::atomic_write(
            &target_path,
            content.as_bytes(),
            opts.force,
            self.slug(),
        )?;

        info!(
            target_session_id,
            path = %outcome.target_path.display(),
            fidelity = ?rendered.fidelity,
            "structured Claude Code session written"
        );

        Ok(Some(StructuredWrite {
            written: WrittenSession {
                paths: vec![outcome.target_path.clone()],
                session_id: target_session_id.clone(),
                resume_command: self.resume_command(&target_session_id),
                backups: outcome.displaced().into_iter().collect(),
                warnings: rendered.warnings,
            },
            fidelity: rendered.fidelity,
            losses: rendered.losses,
        }))
    }

    /// The first half of `write_session_ir`, stopped before the file is placed.
    ///
    /// Neither the session id nor the timestamp reaches `fidelity` or `losses`
    /// — they only fill envelope fields — so the placeholders below cost the
    /// answer nothing, and nothing here touches the filesystem.
    fn grade_session_ir(
        &self,
        ir: &SessionIr,
        budget: &crate::budget::ContextBudget,
    ) -> anyhow::Result<Option<(crate::ir::Fidelity, Vec<crate::ir::Loss>)>> {
        let Some(rendered) =
            super::claude_code_ir_write::render(ir, "dry-run", chrono::Utc::now(), budget)
        else {
            return Ok(None);
        };
        Ok(Some((rendered.fidelity, rendered.losses)))
    }
}

// ---------------------------------------------------------------------------
// Helpers — tool call/result extraction from content blocks
// ---------------------------------------------------------------------------

/// Extract tool invocations from a content value (array of content blocks).
fn extract_tool_calls(content: Option<&serde_json::Value>) -> Vec<ToolCall> {
    let Some(serde_json::Value::Array(blocks)) = content else {
        return vec![];
    };
    blocks
        .iter()
        .filter_map(|block| {
            let obj = block.as_object()?;
            if obj.get("type")?.as_str()? != "tool_use" {
                return None;
            }
            Some(ToolCall {
                id: obj.get("id").and_then(|v| v.as_str()).map(String::from),
                name: obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                arguments: obj.get("input").cloned().unwrap_or(serde_json::Value::Null),
            })
        })
        .collect()
}

/// Extracts text from a Claude `tool_result` `content` or `output` JSON value,
/// handling both plain strings and structured content-block arrays (e.g. MCP tool
/// results `[{"type":"text","text":"..."}]`) without silently dropping output.
fn extract_tool_result_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() {
                        parts.push(s.to_string());
                    }
                } else if let Some(obj) = item.as_object() {
                    if let Some(t) = obj.get("text").and_then(|v| v.as_str()) {
                        if !t.is_empty() {
                            parts.push(t.to_string());
                        }
                    } else if let Some(c) = obj.get("content").and_then(|v| v.as_str()) {
                        if !c.is_empty() {
                            parts.push(c.to_string());
                        }
                    } else if let Ok(serialized) = serde_json::to_string(item) {
                        parts.push(serialized);
                    }
                } else if !item.is_null() {
                    parts.push(item.to_string());
                }
            }
            parts.join("\n")
        }
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Extract tool results from a content value (array of content blocks).
fn extract_tool_results(content: Option<&serde_json::Value>) -> Vec<ToolResult> {
    let Some(serde_json::Value::Array(blocks)) = content else {
        return vec![];
    };
    blocks
        .iter()
        .filter_map(|block| {
            let obj = block.as_object()?;
            if obj.get("type")?.as_str()? != "tool_result" {
                return None;
            }
            let text = obj
                .get("content")
                .filter(|v| !v.is_null())
                .map(extract_tool_result_text)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    obj.get("output")
                        .filter(|v| !v.is_null())
                        .map(extract_tool_result_text)
                })
                .unwrap_or_default();
            Some(ToolResult {
                call_id: obj
                    .get("tool_use_id")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                content: text,
                is_error: obj
                    .get("is_error")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            })
        })
        .collect()
}

// Claude Code has two message record types, and the third one is not a slot.
//
// Measured over the 268-session local corpus: `message.role` is `user` or
// `assistant` on all 67,527 message records, and the `type: "system"` record
// the format does have is chrome — `turn_duration`, `stop_hook_summary`,
// `away_summary`, `compact_boundary`, `local_command` — never an operator
// instruction. A converted system prompt written there would land somewhere
// the replayed context never reads, so `user` is the better target and the
// fold is permanent: this provider's reader returns `MessageRole::User` for it
// and the role is gone for good.
//
// Right, and still a loss, so it is declared rather than performed in silence:
// `pipeline::folded_role("claude-code", …)` names it before the write and the
// conversion carries an `ir::Loss` for it — the same `LossKind::Metadata` at
// `Fidelity::ConversationOnly` that `claude_code_ir_write`'s `recast_roles`
// has always filed on the structured track. Change this match and that table
// has to change with it:
// `conformance_test::no_writer_folds_a_role_without_declaring_it` drives this
// writer and fails if the two disagree, in either direction.
fn claude_entry_type(role: &MessageRole) -> &'static str {
    match role {
        MessageRole::User => "user",
        MessageRole::Assistant => "assistant",
        MessageRole::Tool | MessageRole::System | MessageRole::Other(_) => "user",
    }
}

/// Coerce `tool_use.input` to a JSON object.
///
/// The Anthropic API requires `tool_use.input` to be a JSON object. Source
/// agents (notably Codex) can store tool arguments as a JSON-encoded string.
/// These historical tool calls are never re-executed — they are replayed as
/// context only — so coercing to `{"value": <original>}` is safe for any
/// string that isn't itself a JSON object.
pub(crate) fn coerce_tool_input(arguments: &serde_json::Value) -> serde_json::Value {
    match arguments {
        serde_json::Value::Object(_) => arguments.clone(),
        serde_json::Value::String(s) => match serde_json::from_str::<serde_json::Value>(s) {
            Ok(v @ serde_json::Value::Object(_)) => v,
            _ => serde_json::json!({ "value": s }),
        },
        serde_json::Value::Null => serde_json::json!({}),
        other => serde_json::json!({ "value": other }),
    }
}

fn build_message_content(msg: &CanonicalMessage) -> serde_json::Value {
    match msg.role {
        MessageRole::Assistant => {
            let mut blocks: Vec<serde_json::Value> = Vec::new();
            if !msg.content.is_empty() {
                blocks.push(serde_json::json!({ "type": "text", "text": msg.content }));
            }
            for tc in &msg.tool_calls {
                blocks.push(serde_json::json!({
                    "type": "tool_use",
                    "id": tc.id.as_deref().unwrap_or(""),
                    "name": tc.name,
                    "input": coerce_tool_input(&tc.arguments),
                }));
            }
            // Some source agents (e.g. Gemini) attach tool results directly to
            // the assistant message. Preserve them so multi-hop conversions stay
            // lossless. For the common Codex→Claude path, tool output is
            // reclassified as Tool role in the Codex reader, so codex assistant
            // messages never reach here with results.
            for tr in &msg.tool_results {
                blocks.push(serde_json::json!({
                    "type": "tool_result",
                    "tool_use_id": tr.call_id.as_deref().unwrap_or(""),
                    "content": tr.content,
                    "is_error": tr.is_error,
                }));
            }
            serde_json::Value::Array(blocks)
        }
        _ => {
            if !msg.tool_results.is_empty() {
                let mut blocks: Vec<serde_json::Value> = Vec::new();
                for tr in &msg.tool_results {
                    blocks.push(serde_json::json!({
                        "type": "tool_result",
                        "tool_use_id": tr.call_id.as_deref().unwrap_or(""),
                        "content": tr.content,
                        "is_error": tr.is_error,
                    }));
                }
                // The message's own text, after the results.
                //
                // This arm used to emit the results *instead of* `content`, so a
                // message carrying both was written with its text deleted — and
                // silently, because `claude_extract_text_content` reads only
                // `text` blocks, so the read-back agreed that the message had
                // never had any. Writer and reader shared the mistake and the
                // round-trip compared clean.
                //
                // `tool_result` first and `text` after is Claude Code's own
                // shape, not a guess: 11 user records across the local corpus
                // are `(tool_result, text)` in that order and none the other way
                // round, and the Anthropic API requires tool results to lead the
                // block list. `reader_extracts_tool_results` pins the same
                // ordering from the reading side.
                if !msg.content.is_empty() {
                    blocks.push(serde_json::json!({ "type": "text", "text": msg.content }));
                }
                serde_json::Value::Array(blocks)
            } else {
                serde_json::Value::String(msg.content.clone())
            }
        }
    }
}

fn build_inner_message(
    msg: &CanonicalMessage,
    session_model_name: Option<&str>,
    entry_type: &str,
) -> serde_json::Value {
    let mut inner_msg = serde_json::json!({
        "role": entry_type,
        "content": build_message_content(msg),
    });
    if let Some(ref author) = msg.author {
        inner_msg["model"] = serde_json::Value::String(author.clone());
    } else if entry_type == "assistant"
        && let Some(model) = session_model_name
    {
        inner_msg["model"] = serde_json::Value::String(model.to_string());
    }
    // Claude Code's resume loader expects assistant messages to carry the full
    // Anthropic message envelope (id / type / model / stop_reason / usage),
    // the same shape its own API responses are persisted in. Without these
    // fields, `claude --resume` hangs on load and reports "Failed to resume
    // session". The source agent doesn't provide real values, so synthesize
    // benign defaults; provenance is preserved in `model` when available.
    if entry_type == "assistant" {
        inner_msg["id"] =
            serde_json::Value::String(format!("msg_ags_{}", uuid::Uuid::new_v4().simple()));
        inner_msg["type"] = serde_json::Value::String("message".to_string());
        if inner_msg.get("model").is_none() {
            inner_msg["model"] = serde_json::Value::String("unknown".to_string());
        }
        inner_msg["stop_reason"] = serde_json::Value::String("end_turn".to_string());
        inner_msg["stop_sequence"] = serde_json::Value::Null;
        inner_msg["usage"] = serde_json::json!({
            "input_tokens": 0,
            "output_tokens": 0,
        });
    }
    inner_msg
}

fn claude_session_id_hint(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    claude_session_id_hint_from_file(file)
}

fn claude_session_id_hint_from_file(file: std::fs::File) -> Option<String> {
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok).take(8) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(session_id) = entry.get("sessionId").and_then(|v| v.as_str()) {
            return Some(session_id.to_string());
        }
    }
    None
}

fn claude_extract_text_content(content: Option<&serde_json::Value>) -> String {
    let Some(value) = content else {
        return String::new();
    };

    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(blocks) => {
            let mut parts: Vec<String> = Vec::new();
            for block in blocks {
                match block {
                    serde_json::Value::String(s) => parts.push(s.clone()),
                    serde_json::Value::Object(obj) => {
                        let block_type = obj.get("type").and_then(|v| v.as_str());
                        if (matches!(block_type, Some("text") | Some("input_text"))
                            || block_type.is_none())
                            && let Some(text) = obj.get("text").and_then(|v| v.as_str())
                        {
                            parts.push(text.to_string());
                        }
                    }
                    _ => {}
                }
            }
            parts.join("\n")
        }
        serde_json::Value::Object(obj) => obj
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::{build_inner_message, build_message_content, claude_entry_type, project_dir_key};
    use crate::model::{CanonicalMessage, MessageRole, ToolCall, ToolResult};
    use std::path::Path;

    #[test]
    fn project_dir_key_matches_observed_workspace_mapping() {
        let got = project_dir_key(Path::new("/data/projects/cross_agent_session_resumer"));
        assert_eq!(got, "-data-projects-cross-agent-session-resumer");
    }

    #[test]
    fn project_dir_key_replaces_dots_underscores_and_slashes() {
        let got = project_dir_key(Path::new("/data/projects/jeffreys-skills.md"));
        assert_eq!(got, "-data-projects-jeffreys-skills-md");
    }

    #[test]
    fn project_dir_key_handles_simple_home_paths() {
        let got = project_dir_key(Path::new("/home/ubuntu"));
        assert_eq!(got, "-home-ubuntu");
    }

    fn sample_message(role: MessageRole, content: &str) -> CanonicalMessage {
        CanonicalMessage {
            idx: 0,
            role,
            content: content.to_string(),
            timestamp: None,
            author: None,
            tool_calls: Vec::new(),
            tool_results: Vec::new(),
            extra: serde_json::Value::Null,
        }
    }

    #[test]
    fn writer_assistant_content_serializes_text_and_tool_use_blocks() {
        let mut msg = sample_message(MessageRole::Assistant, "Plan generated.");
        msg.tool_calls.push(ToolCall {
            id: Some("tool-1".to_string()),
            name: "Read".to_string(),
            arguments: serde_json::json!({"file_path": "src/main.rs"}),
        });

        let content = build_message_content(&msg);
        let blocks = content
            .as_array()
            .expect("assistant content should be serialized as blocks");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "text");
        assert_eq!(blocks[0]["text"], "Plan generated.");
        assert_eq!(blocks[1]["type"], "tool_use");
        assert_eq!(blocks[1]["id"], "tool-1");
        assert_eq!(blocks[1]["name"], "Read");
    }

    #[test]
    fn writer_non_assistant_tool_results_serialize_as_blocks() {
        let mut msg = sample_message(MessageRole::Tool, "");
        msg.tool_results.push(ToolResult {
            call_id: Some("call-42".to_string()),
            content: "Done".to_string(),
            is_error: false,
        });

        let content = build_message_content(&msg);
        let blocks = content
            .as_array()
            .expect("tool result content should be serialized as blocks");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks[0]["tool_use_id"], "call-42");
        assert_eq!(blocks[0]["content"], "Done");
        assert_eq!(blocks[0]["is_error"], false);
    }

    /// A non-assistant message with both fields keeps both.
    ///
    /// This arm used to emit the tool results *instead of* `content`, which
    /// deleted the message's own text on write. It was invisible because
    /// `claude_extract_text_content` reads only `text` blocks, so the read-back
    /// agreed there had never been any: the writer's mistake and the reader's
    /// blind spot were the same mistake, and the round-trip compared clean.
    /// `tests/claude_code_shape_test.rs` asserts the whole round-trip; this
    /// pins the block order the reader depends on.
    #[test]
    fn writer_non_assistant_keeps_content_alongside_tool_results() {
        let mut msg = sample_message(MessageRole::Tool, "the file was already up to date");
        msg.tool_results.push(ToolResult {
            call_id: Some("call-42".to_string()),
            content: "0 replacements made".to_string(),
            is_error: false,
        });

        let content = build_message_content(&msg);
        let blocks = content.as_array().expect("blocks");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks[0]["content"], "0 replacements made");
        assert_eq!(blocks[1]["type"], "text");
        assert_eq!(blocks[1]["text"], "the file was already up to date");
    }

    #[test]
    fn writer_inner_message_uses_fallback_model_for_assistant() {
        let msg = sample_message(MessageRole::Assistant, "hi");
        let inner = build_inner_message(&msg, Some("claude-3-7-sonnet"), "assistant");
        assert_eq!(inner["role"], "assistant");
        assert_eq!(inner["model"], "claude-3-7-sonnet");
    }

    #[test]
    fn writer_entry_type_maps_non_assistant_roles_to_user() {
        assert_eq!(claude_entry_type(&MessageRole::User), "user");
        assert_eq!(claude_entry_type(&MessageRole::Assistant), "assistant");
        assert_eq!(claude_entry_type(&MessageRole::Tool), "user");
        assert_eq!(claude_entry_type(&MessageRole::System), "user");
        assert_eq!(
            claude_entry_type(&MessageRole::Other("reviewer".to_string())),
            "user"
        );
    }

    // -----------------------------------------------------------------------
    // Reader unit tests
    // -----------------------------------------------------------------------

    use super::ClaudeCode;
    use crate::providers::Provider;
    use std::io::Write;

    /// Write JSONL content to a temp file and read it back.
    fn read_cc_jsonl(content: &str) -> crate::model::CanonicalSession {
        let mut tmp = tempfile::NamedTempFile::with_suffix(".jsonl").unwrap();
        tmp.write_all(content.as_bytes()).unwrap();
        tmp.flush().unwrap();
        ClaudeCode
            .read_session(tmp.path())
            .unwrap_or_else(|e| panic!("read_session failed: {e}"))
    }

    #[test]
    fn reader_basic_user_assistant_exchange() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s1","cwd":"/tmp/proj","message":{"role":"user","content":"Hello"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s1","cwd":"/tmp/proj","message":{"role":"assistant","content":[{"type":"text","text":"Hi there"}],"model":"claude-3"},"uuid":"u2","timestamp":"2026-01-01T00:00:05Z"}"#,
        );
        assert_eq!(session.session_id, "s1");
        assert_eq!(session.messages.len(), 2);
        assert_eq!(session.messages[0].role, MessageRole::User);
        assert_eq!(session.messages[0].content, "Hello");
        assert_eq!(session.messages[1].role, MessageRole::Assistant);
        assert_eq!(session.messages[1].content, "Hi there");
        assert_eq!(
            session.workspace,
            Some(std::path::PathBuf::from("/tmp/proj"))
        );
        assert_eq!(session.model_name.as_deref(), Some("claude-3"));
    }

    #[test]
    fn reader_string_content_for_assistant() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s2","message":{"role":"user","content":"Q"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s2","message":{"role":"assistant","content":"A plain string answer"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(session.messages[1].content, "A plain string answer");
    }

    #[test]
    fn reader_skips_non_conversational_types() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s3","message":{"role":"user","content":"Hi"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"file-history-snapshot","data":{"files":{}}}
{"type":"summary","summary":"test summary"}
{"type":"assistant","sessionId":"s3","message":{"role":"assistant","content":[{"type":"text","text":"Hello"}],"model":"m1"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(session.messages.len(), 2);
    }

    #[test]
    fn reader_skips_empty_content_messages() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s4","message":{"role":"user","content":"Real"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s4","message":{"role":"assistant","content":""},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}
{"type":"assistant","sessionId":"s4","message":{"role":"assistant","content":"   "},"uuid":"u3","timestamp":"2026-01-01T00:00:02Z"}
{"type":"assistant","sessionId":"s4","message":{"role":"assistant","content":[{"type":"text","text":"Valid"}],"model":"m1"},"uuid":"u4","timestamp":"2026-01-01T00:00:03Z"}"#,
        );
        assert_eq!(session.messages.len(), 2);
        assert_eq!(session.messages[1].content, "Valid");
    }

    #[test]
    fn reader_extracts_tool_calls() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s5","message":{"role":"user","content":"Read the file"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s5","message":{"role":"assistant","content":[{"type":"text","text":"Reading it now."},{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"main.rs"}}],"model":"m1"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(session.messages[1].content, "Reading it now.");
        assert_eq!(session.messages[1].tool_calls.len(), 1);
        assert_eq!(session.messages[1].tool_calls[0].name, "Read");
        assert_eq!(session.messages[1].tool_calls[0].id.as_deref(), Some("t1"));
    }

    #[test]
    fn reader_extracts_tool_results() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s6","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"file contents here","is_error":false},{"type":"text","text":"Here's the result"}]},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s6","message":{"role":"assistant","content":[{"type":"text","text":"Got it"}],"model":"m1"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        // User message has text + tool_result, so content includes "Here's the result".
        assert_eq!(session.messages[0].tool_results.len(), 1);
        assert_eq!(
            session.messages[0].tool_results[0].content,
            "file contents here"
        );
    }

    #[test]
    fn reader_session_id_fallback_to_filename() {
        let session = read_cc_jsonl(
            r#"{"type":"user","message":{"role":"user","content":"No sessionId field"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","message":{"role":"assistant","content":"Reply"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        // No sessionId in content → falls back to filename stem.
        assert!(!session.session_id.is_empty());
    }

    #[test]
    fn reader_tolerates_malformed_lines() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s7","message":{"role":"user","content":"Valid 1"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
not json at all
{"broken json
{"type":"assistant","sessionId":"s7","message":{"role":"assistant","content":"Valid 2"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(session.messages.len(), 2);
    }

    #[test]
    fn reader_preserves_git_branch_in_metadata() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s8","gitBranch":"feature/foo","message":{"role":"user","content":"Hi"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s8","message":{"role":"assistant","content":"Hello"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(session.metadata["gitBranch"].as_str(), Some("feature/foo"));
    }

    #[test]
    fn reader_preserves_version_in_metadata() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s9","version":"1.2.3","message":{"role":"user","content":"Hi"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s9","message":{"role":"assistant","content":"Hello"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(session.metadata["claudeVersion"].as_str(), Some("1.2.3"));
    }

    #[test]
    fn reader_native_name_from_custom_title_wins() {
        // `/rename` custom title must win over the auto-generated ai-title.
        let session = read_cc_jsonl(
            r#"{"type":"ai-title","aiTitle":"Auto generated title","sessionId":"s10"}
{"type":"user","sessionId":"s10","message":{"role":"user","content":"Hi"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"custom-title","customTitle":"My Renamed Session","sessionId":"s10"}
{"type":"assistant","sessionId":"s10","message":{"role":"assistant","content":"Hello"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(
            crate::model::native_name_from_metadata(&session.metadata).as_deref(),
            Some("My Renamed Session")
        );
    }

    #[test]
    fn reader_native_name_falls_back_to_ai_title() {
        let session = read_cc_jsonl(
            r#"{"type":"ai-title","aiTitle":"Auto generated title","sessionId":"s11"}
{"type":"user","sessionId":"s11","message":{"role":"user","content":"Hi"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s11","message":{"role":"assistant","content":"Hello"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(
            crate::model::native_name_from_metadata(&session.metadata).as_deref(),
            Some("Auto generated title")
        );
    }

    #[test]
    fn reader_native_name_absent_without_title_entries() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s12","message":{"role":"user","content":"Hi"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s12","message":{"role":"assistant","content":"Hello"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert!(
            crate::model::native_name_from_metadata(&session.metadata).is_none(),
            "sessions without title metadata must have no native name"
        );
    }

    #[test]
    fn reader_title_from_first_user_message() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s10","message":{"role":"user","content":"Fix the authentication bug in login.rs"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s10","message":{"role":"assistant","content":"Done"},"uuid":"u2","timestamp":"2026-01-01T00:00:01Z"}"#,
        );
        assert_eq!(
            session.title.as_deref(),
            Some("Fix the authentication bug in login.rs")
        );
    }

    #[test]
    fn reader_timestamp_tracking() {
        let session = read_cc_jsonl(
            r#"{"type":"user","sessionId":"s11","message":{"role":"user","content":"Start"},"uuid":"u1","timestamp":"2026-01-01T00:00:00Z"}
{"type":"assistant","sessionId":"s11","message":{"role":"assistant","content":"Middle"},"uuid":"u2","timestamp":"2026-01-01T00:05:00Z"}
{"type":"user","sessionId":"s11","message":{"role":"user","content":"End"},"uuid":"u3","timestamp":"2026-01-01T00:10:00Z"}
{"type":"assistant","sessionId":"s11","message":{"role":"assistant","content":"Done"},"uuid":"u4","timestamp":"2026-01-01T00:15:00Z"}"#,
        );
        assert!(session.started_at.is_some());
        assert!(session.ended_at.is_some());
        assert!(session.started_at.unwrap() < session.ended_at.unwrap());
    }

    #[test]
    fn reader_empty_file_returns_empty_session() {
        let session = read_cc_jsonl("");
        assert_eq!(session.messages.len(), 0);
    }

    // -----------------------------------------------------------------------
    // Writer helper unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn writer_user_content_serializes_as_plain_string() {
        let msg = sample_message(MessageRole::User, "Just text");
        let content = build_message_content(&msg);
        assert!(
            content.is_string(),
            "CC user content should serialize as plain string"
        );
        assert_eq!(content.as_str().unwrap(), "Just text");
    }

    #[test]
    fn writer_assistant_empty_content_only_tool_calls() {
        let mut msg = sample_message(MessageRole::Assistant, "");
        msg.tool_calls.push(ToolCall {
            id: Some("t1".to_string()),
            name: "Bash".to_string(),
            arguments: serde_json::json!({"command": "ls"}),
        });
        let content = build_message_content(&msg);
        let blocks = content
            .as_array()
            .expect("assistant content should be array");
        // No text block since content is empty, only tool_use.
        assert_eq!(blocks.len(), 1, "should have only tool_use block");
        assert_eq!(blocks[0]["type"], "tool_use");
        assert_eq!(blocks[0]["name"], "Bash");
    }

    #[test]
    fn writer_multiple_tool_calls_all_serialized() {
        let mut msg = sample_message(MessageRole::Assistant, "Running two tools.");
        msg.tool_calls.push(ToolCall {
            id: Some("t1".to_string()),
            name: "Read".to_string(),
            arguments: serde_json::json!({"file_path": "a.rs"}),
        });
        msg.tool_calls.push(ToolCall {
            id: Some("t2".to_string()),
            name: "Write".to_string(),
            arguments: serde_json::json!({"file_path": "b.rs"}),
        });
        let content = build_message_content(&msg);
        let blocks = content.as_array().unwrap();
        assert_eq!(blocks.len(), 3, "text + 2 tool_use blocks");
        assert_eq!(blocks[0]["type"], "text");
        assert_eq!(blocks[1]["type"], "tool_use");
        assert_eq!(blocks[1]["name"], "Read");
        assert_eq!(blocks[2]["type"], "tool_use");
        assert_eq!(blocks[2]["name"], "Write");
    }

    #[test]
    fn writer_tool_result_error_flag_preserved() {
        let mut msg = sample_message(MessageRole::Tool, "");
        msg.tool_results.push(ToolResult {
            call_id: Some("call-err".to_string()),
            content: "permission denied".to_string(),
            is_error: true,
        });
        let content = build_message_content(&msg);
        let blocks = content.as_array().unwrap();
        assert_eq!(blocks[0]["is_error"], true);
        assert_eq!(blocks[0]["content"], "permission denied");
    }

    #[test]
    fn writer_inner_message_user_no_model_field() {
        let msg = sample_message(MessageRole::User, "question");
        let inner = build_inner_message(&msg, Some("claude-3-opus"), "user");
        assert_eq!(inner["role"], "user");
        // User messages should not have model field.
        assert!(inner.get("model").is_none());
    }

    #[test]
    fn writer_inner_message_assistant_explicit_author_overrides_session() {
        let mut msg = sample_message(MessageRole::Assistant, "answer");
        msg.author = Some("claude-4-opus".to_string());
        let inner = build_inner_message(&msg, Some("claude-3-opus"), "assistant");
        // Explicit author on message should override session model name.
        assert_eq!(inner["model"], "claude-4-opus");
    }

    #[test]
    fn reader_compaction_multi_epoch_keeps_only_post_boundary_and_preserves_titles() {
        let content = concat!(
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"u-e1","isSidechain":false,"timestamp":"2026-12-01T01:00:00Z","message":{"role":"user","content":"Build the distributed cache"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-compact","cwd":"/work/cache","uuid":"a-e1","isSidechain":false,"timestamp":"2026-12-01T01:01:00Z","message":{"role":"assistant","model":"claude-sonnet-4","content":[{"type":"text","text":"Epoch 1 old response"}]}}"#,
            "\n",
            r#"{"type":"ai-title","sessionId":"s-compact","aiTitle":"Distributed Cache Design"}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"u-side-1","isSidechain":true,"timestamp":"2026-12-01T01:02:00Z","message":{"role":"user","content":"Sidechain exploration"}}"#,
            "\n",
            r#"{"type":"system","subtype":"compact_boundary","sessionId":"s-compact","uuid":"cb-1","parentUuid":null,"logicalParentUuid":"a-e1","timestamp":"2026-12-01T02:00:00Z","compactMetadata":{"trigger":"auto","preservedMessages":{"anchorUuid":"sum-1","uuids":["a-e1"],"allUuids":["a-e1"]}}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"sum-1","parentUuid":"cb-1","isSidechain":false,"isCompactSummary":true,"timestamp":"2026-12-01T02:00:05Z","message":{"role":"user","content":"This session is being continued from a previous conversation (epoch 1)."}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"u-e2-drop","isSidechain":false,"timestamp":"2026-12-01T02:05:00Z","message":{"role":"user","content":"Epoch 2 discarded turn"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-compact","cwd":"/work/cache","uuid":"a-keep","isSidechain":false,"timestamp":"2026-12-01T02:06:00Z","message":{"role":"assistant","model":"claude-sonnet-4","content":[{"type":"text","text":"Preserved tool turn"},{"type":"tool_use","id":"toolu_keep_1","name":"Read","input":{"file_path":"cache.rs"}}]}}"#,
            "\n",
            r#"{"type":"system","subtype":"compact_boundary","sessionId":"s-compact","uuid":"cb-2","parentUuid":null,"logicalParentUuid":"a-keep","timestamp":"2026-12-01T03:00:00Z","compactMetadata":{"trigger":"auto","preservedMessages":{"anchorUuid":"sum-2","uuids":["a-keep"],"allUuids":["a-keep"]}}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"sum-2","parentUuid":"cb-2","isSidechain":false,"isCompactSummary":true,"timestamp":"2026-12-01T03:00:05Z","message":{"role":"user","content":"This session is being continued from a previous conversation (epoch 2)."}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-compact","cwd":"/work/cache","uuid":"a-keep","isSidechain":false,"timestamp":"2026-12-01T03:00:06Z","message":{"role":"assistant","model":"claude-sonnet-4","content":[{"type":"text","text":"Preserved tool turn"},{"type":"tool_use","id":"toolu_keep_1","name":"Read","input":{"file_path":"cache.rs"}}]}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"u-side-2","isSidechain":true,"timestamp":"2026-12-01T03:01:00Z","message":{"role":"user","content":"Post-compaction sidechain should be skipped"}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-compact","cwd":"/work/cache","uuid":"u-post","isSidechain":false,"timestamp":"2026-12-01T03:02:00Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_keep_1","content":"cache contents","is_error":false},{"type":"text","text":"Continue with sharding"}]}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-compact","cwd":"/work/cache","uuid":"a-post-1","isSidechain":false,"timestamp":"2026-12-01T03:03:00Z","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"Sharding plan ready."}]}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-compact","cwd":"/work/cache","uuid":"a-post-2","isSidechain":false,"timestamp":"2026-12-01T03:04:00Z","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"Tests green."}]}}"#,
        );

        let session = read_cc_jsonl(content);
        let kept_uuids: Vec<&str> = session
            .messages
            .iter()
            .map(|m| m.extra["uuid"].as_str().unwrap())
            .collect();
        assert_eq!(
            kept_uuids,
            vec!["sum-2", "a-keep", "u-post", "a-post-1", "a-post-2"],
            "must keep summary -> preserved -> post-boundary turns with zero earlier epochs, sidechains, or duplicates"
        );

        // Zero duplicate tool_use.id values.
        let tool_ids: Vec<&str> = session
            .messages
            .iter()
            .flat_map(|m| m.tool_calls.iter().filter_map(|tc| tc.id.as_deref()))
            .collect();
        assert_eq!(tool_ids, vec!["toolu_keep_1"]);

        // Original first user title, native_name, whole-file timestamps, and active-window model preserved.
        assert_eq!(
            session.title.as_deref(),
            Some("Build the distributed cache")
        );
        assert_eq!(
            crate::model::native_name_from_metadata(&session.metadata).as_deref(),
            Some("Distributed Cache Design")
        );
        assert_eq!(
            session.started_at,
            Some(
                chrono::DateTime::parse_from_rfc3339("2026-12-01T01:00:00Z")
                    .unwrap()
                    .timestamp_millis()
            )
        );
        assert_eq!(
            session.ended_at,
            Some(
                chrono::DateTime::parse_from_rfc3339("2026-12-01T03:04:00Z")
                    .unwrap()
                    .timestamp_millis()
            )
        );
        assert_eq!(session.model_name.as_deref(), Some("claude-opus-4-6"));

        // Cage write appends trailing ai-title line and round-trips cleanly.
        let tmp = tempfile::tempdir().unwrap();
        let written = ClaudeCode
            .write_session_to_cage_home(
                tmp.path(),
                &session,
                &crate::providers::WriteOptions { force: false },
            )
            .unwrap();
        let written_raw = std::fs::read_to_string(&written.paths[0]).unwrap();
        let written_lines: Vec<serde_json::Value> = written_raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(written_lines.len(), session.messages.len() + 1);
        let tail = written_lines.last().unwrap();
        assert_eq!(tail["type"], "ai-title");
        assert_eq!(tail["sessionId"], written.session_id);
        assert_eq!(tail["aiTitle"], "Distributed Cache Design");

        let readback = ClaudeCode.read_session(&written.paths[0]).unwrap();
        assert_eq!(readback.messages.len(), session.messages.len());
        assert_eq!(
            crate::model::native_name_from_metadata(&readback.metadata).as_deref(),
            Some("Distributed Cache Design")
        );
    }

    #[test]
    fn reader_legacy_compact_boundary_without_preserved_messages_drops_prior_epochs() {
        let content = concat!(
            r#"{"type":"user","sessionId":"s-legacy-cb","cwd":"/work/app","uuid":"u-old-1","timestamp":"2026-12-01T01:00:00Z","message":{"role":"user","content":"Original legacy task"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-legacy-cb","cwd":"/work/app","uuid":"a-old-1","timestamp":"2026-12-01T01:01:00Z","message":{"role":"assistant","model":"claude-3-7-sonnet","content":[{"type":"text","text":"Old work that should be dropped"}]}}"#,
            "\n",
            r#"{"type":"system","subtype":"compact_boundary","sessionId":"s-legacy-cb","uuid":"cb-legacy","parentUuid":null,"timestamp":"2026-12-01T02:00:00Z","compactMetadata":{"trigger":"auto"}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-legacy-cb","cwd":"/work/app","uuid":"sum-legacy","isCompactSummary":true,"timestamp":"2026-12-01T02:00:02Z","message":{"role":"user","content":"This session is being continued from a previous conversation."}}"#,
            "\n",
            r#"{"type":"user","sessionId":"s-legacy-cb","cwd":"/work/app","uuid":"u-new-1","timestamp":"2026-12-01T02:01:00Z","message":{"role":"user","content":"Proceed with step 2"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s-legacy-cb","cwd":"/work/app","uuid":"a-new-1","timestamp":"2026-12-01T02:02:00Z","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"Step 2 completed."}]}}"#,
        );

        let session = read_cc_jsonl(content);
        let kept_uuids: Vec<&str> = session
            .messages
            .iter()
            .map(|m| m.extra["uuid"].as_str().unwrap())
            .collect();
        assert_eq!(kept_uuids, vec!["sum-legacy", "u-new-1", "a-new-1"]);
        assert_eq!(session.title.as_deref(), Some("Original legacy task"));
        assert_eq!(session.model_name.as_deref(), Some("claude-opus-4-6"));
    }
}
