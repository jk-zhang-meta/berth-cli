//! Unified Cross-Platform Pure-Rust Session Hub (`bh ls`, `bh resume`, `bh save`, `bh info`).
//!
//! Aggregates sessions across:
//! 1. Host provider homes (`~/.claude`, `~/.codex`, `~/.grok`, `~/.gemini/antigravity-cli`, etc.)
//! 2. ALL Berth Sandbox Cage homes (`<state_dir>/cages/*/home/{.claude,.codex,.grok,.gemini/antigravity-cli}`)
//! 3. Berth Cloud Vault (1 GiB/user default quota) + local/git/sftp remote stores
//!
//! Renders a blazing-fast pure-Rust `crossterm` interactive TUI across Linux/WSL2, macOS,
//! and native Windows (with panic-hook + signal terminal restoration safe under `panic = "abort"`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local, Utc};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::terminal::{self, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{cursor, execute};
use serde::{Deserialize, Serialize};

use crate::berth::{BerthConfig, BerthPaths, load_config, write_private_file_atomic};
use crate::bundle::{BundleDecryption, UnpackedBundle};
use crate::discovery::ProviderRegistry;
use crate::model::{CanonicalMessage, CanonicalSession, MessageRole, truncate_title};
use crate::providers::claude_code::ClaudeCode;
use crate::providers::codex::Codex;
use crate::providers::{Provider, WriteOptions};
use crate::sandbox::AccountCageHome;
use crate::vault_sync::{
    BerthQuotaInfo, StoreBackendConfig, VaultRecordSummary, berth_vault_download,
    berth_vault_patch, default_age_identity_path,
    format_bytes_human, load_store_registry, local_dir_delete,
    local_dir_get_bundle, local_dir_load_index, render_quota_bar,
    save_session_file_to_store_anchored,
};

const SESSION_LABELS_FILE: &str = "session-labels.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum SessionOrigin {
    Host,
    Cage(String),
    CloudVault(String),
    LocalStore(String),
}

impl SessionOrigin {
    pub fn short_tag(&self) -> String {
        match self {
            Self::Host => "host".to_string(),
            Self::Cage(k) => format!("cage:{k}"),
            Self::CloudVault(_) => "cloud".to_string(),
            Self::LocalStore(s) => format!("store:{s}"),
        }
    }

    pub fn is_cloud(&self) -> bool {
        matches!(self, Self::CloudVault(_))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedSessionRow {
    pub session_id: String,
    pub provider: String,
    pub origin: SessionOrigin,
    pub title: String,
    #[serde(default)]
    pub custom_name: Option<String>,
    pub workspace: String,
    #[serde(default)]
    pub workspace_id: Option<String>,
    pub git_branch: String,
    pub message_count: usize,
    pub size_bytes: u64,
    pub updated_at: DateTime<Utc>,
    pub pinned: bool,
    pub encrypted: bool,
    pub in_cloud: bool,
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub source_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_store_cache_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cage_home_root: Option<PathBuf>,
}

impl UnifiedSessionRow {
    pub fn display_title(&self) -> String {
        let raw = self
            .custom_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.title);
        sanitize_terminal_text(raw)
    }

    pub fn short_provider(&self) -> &'static str {
        match self.provider.as_str() {
            "claude-code" | "claude" => "claude",
            "codex" => "codex",
            "antigravity" | "agy" => "agy",
            "grok" => "grok",
            "gemini" => "gemini",
            "opencode" => "opencode",
            _ => "other",
        }
    }

    pub fn label_key(&self) -> String {
        format!("{}:{}:{}", self.origin.short_tag(), self.provider, self.session_id)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalSessionLabel {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionLabelsStore {
    pub labels: BTreeMap<String, LocalSessionLabel>,
}

pub fn load_session_labels(paths: &BerthPaths) -> SessionLabelsStore {
    let f = paths.state_dir.join(SESSION_LABELS_FILE);
    fs::read_to_string(&f)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_session_labels(paths: &BerthPaths, store: &SessionLabelsStore) -> Result<()> {
    fs::create_dir_all(&paths.state_dir)?;
    let bytes = serde_json::to_vec_pretty(store)?;
    write_private_file_atomic(&paths.state_dir.join(SESSION_LABELS_FILE), &bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// Strips ANSI escape sequences and ASCII control characters from untrusted titles
/// before writing to any terminal.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(n) = chars.next() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\n' || c == '\r' || c == '\t' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Canonicalizes workspace spelling for reliable cross-OS / symlink / case comparison.
pub fn normalize_workspace_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return String::new();
    }
    let p = Path::new(trimmed);
    let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    resolved.to_string_lossy().replace('\\', "/").to_ascii_lowercase()
}

#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    pub rows: Vec<UnifiedSessionRow>,
    pub quota: Option<BerthQuotaInfo>,
    pub cloud_online: bool,
    pub cloud_error: Option<String>,
}

/// Discovers sessions across Host homes, ALL Berth Sandbox Cage homes, and Berth Cloud Vault.
pub fn discover_unified_sessions(
    paths: &BerthPaths,
    include_cloud: bool,
    provider_filter: Option<&str>,
) -> DiscoveryResult {
    let labels = load_session_labels(paths);
    let mut rows: Vec<UnifiedSessionRow> = Vec::new();
    let mut cloud_ids: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut quota = None;
    let mut cloud_online = false;
    let mut cloud_error = None;

    // 1. Fetch Berth Cloud Vault metadata (non-blocking fail-soft if offline or not logged in),
    //    pinning the exact resolved owner cache partition so online & offline listing NEVER mix owners!
    let mut resolved_berth_cache: Option<PathBuf> = None;
    if include_cloud {
        match crate::vault_sync::berth_vault_list_with_owner_cache(paths, provider_filter, None) {
            Ok((items, q, owner_cache)) => {
                cloud_online = true;
                quota = Some(q);
                resolved_berth_cache = Some(owner_cache);
                for item in items {
                    if !item.source_session_id.is_empty() {
                        cloud_ids.insert(
                            (item.provider.clone(), item.source_session_id.clone()),
                            item.vault_id.clone(),
                        );
                    }
                    rows.push(row_from_vault_summary(&item, SessionOrigin::CloudVault(item.vault_id.clone())));
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if !msg.contains("berth is not configured") {
                    cloud_error = Some(msg);
                }
            }
        }
    }

    // 2. Scan Host homes (Claude Code, Codex, Grok, Antigravity, Gemini, OpenCode, etc.).
    let host_home = dirs::home_dir();
    if let Some(ref home) = host_home {
        collect_provider_homes(
            home,
            &SessionOrigin::Host,
            None,
            None,
            provider_filter,
            &cloud_ids,
            &labels,
            &mut rows,
        );
    }

    // 3. Scan ALL Berth Sandbox Cage homes (`<state_dir>/cages/<acct>/home` AND
    // workspace-scoped `<state_dir>/cages/<acct>/ws-<id>/home`).
    let cages_root = paths.state_dir.join("cages");
    if let Ok(entries) = fs::read_dir(&cages_root) {
        for entry in entries.flatten() {
            let cage_dir = entry.path();
            if !cage_dir.is_dir() {
                continue;
            }
            let Some(acct_key) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            let legacy_home = cage_dir.join("home");
            if legacy_home.is_dir() {
                collect_provider_homes(
                    &legacy_home,
                    &SessionOrigin::Cage(acct_key.clone()),
                    None,
                    None,
                    provider_filter,
                    &cloud_ids,
                    &labels,
                    &mut rows,
                );
            }
            if let Ok(sub_entries) = fs::read_dir(&cage_dir) {
                for sub in sub_entries.flatten() {
                    let name = sub.file_name();
                    let Some(name_str) = name.to_str() else {
                        continue;
                    };
                    let Some(ws_id) = name_str.strip_prefix("ws-") else {
                        continue;
                    };
                    let ws_home = sub.path().join("home");
                    if ws_home.is_dir() {
                        let host_ws_root = read_cage_host_workspace_root(&sub.path());
                        collect_provider_homes(
                            &ws_home,
                            &SessionOrigin::Cage(format!("{acct_key}/ws-{ws_id}")),
                            Some(ws_id),
                            host_ws_root.as_deref(),
                            provider_filter,
                            &cloud_ids,
                            &labels,
                            &mut rows,
                        );
                    }
                }
            }
        }
    }

    // 4. Include local vault cache records across all registered store caches.
    let mut existing_vids: std::collections::HashSet<String> = rows
        .iter()
        .filter_map(|r| r.vault_id.clone())
        .collect();
    for (store_label, cache_dir) in crate::vault_sync::all_local_cache_roots_with_berth_override(
        paths,
        resolved_berth_cache.as_deref(),
    ) {
        if let Ok(idx) = local_dir_load_index(&cache_dir) {
            for rec in idx.records.values() {
                if !existing_vids.contains(&rec.vault_id) {
                    if let Some(pf) = provider_filter {
                        if !matches_provider_filter(&rec.provider, pf) {
                            continue;
                        }
                    }
                    existing_vids.insert(rec.vault_id.clone());
                    let mut row = row_from_vault_summary(
                        rec,
                        SessionOrigin::LocalStore(store_label.clone()),
                    );
                    row.local_store_cache_dir = Some(cache_dir.clone());
                    rows.push(row);
                }
            }
        }
    }

    // Sort: pinned first, then most recently updated descending.
    rows.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });

    DiscoveryResult {
        rows,
        quota,
        cloud_online,
        cloud_error,
    }
}

fn read_cage_host_workspace_root(ws_dir: &Path) -> Option<String> {
    let meta_path = ws_dir.join("workspace.json");
    let raw = fs::read_to_string(&meta_path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    v.get("host_workspace_root")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn map_guest_workspace_to_host(guest_ws: &str, host_ws_root: Option<&str>) -> String {
    let Some(host_root) = host_ws_root.filter(|s| !s.trim().is_empty()) else {
        return guest_ws.to_string();
    };
    let trimmed = guest_ws.trim();
    if trimmed.is_empty() || trimmed == "/workspace" {
        return host_root.to_string();
    }
    if let Some(rel) = trimmed.strip_prefix("/workspace/") {
        return Path::new(host_root).join(rel).to_string_lossy().into_owned();
    }
    trimmed.to_string()
}

fn is_real_dir_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn collect_provider_homes(
    home_root: &Path,
    origin: &SessionOrigin,
    ws_id: Option<&str>,
    host_ws_root: Option<&str>,
    provider_filter: Option<&str>,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    out: &mut Vec<UnifiedSessionRow>,
) {
    let start_len = out.len();
    let is_cage = matches!(origin, SessionOrigin::Cage(_));
    let cage_anchor = is_cage.then_some(home_root);
    if is_cage && !is_real_dir_no_symlink(home_root) {
        return;
    }

    // Claude Code
    if provider_filter.is_none_or(|f| matches_provider_filter("claude-code", f)) {
        let claude_dir = home_root.join(".claude");
        if (!is_cage && claude_dir.is_dir()) || (is_cage && is_real_dir_no_symlink(&claude_dir)) {
            let listing = ClaudeCode::list_sessions_in_home(&claude_dir);
            for (sid, path) in listing.sessions {
                if let Some(mut row) =
                    quick_inspect_claude_jsonl(&sid, &path, origin.clone(), cage_anchor)
                {
                    apply_cloud_and_labels(&mut row, cloud_ids, labels);
                    out.push(row);
                }
            }
        }
    }

    // Codex
    if provider_filter.is_none_or(|f| matches_provider_filter("codex", f)) {
        let codex_dir = home_root.join(".codex");
        if (!is_cage && codex_dir.is_dir()) || (is_cage && is_real_dir_no_symlink(&codex_dir)) {
            // NEVER open SQLite by host pathname inside a writable cage home (rollout JSONL
            // already provides title/cwd/git_branch under kernel-pinned dir_fd!).
            let db_titles = if is_cage {
                std::collections::HashMap::new()
            } else {
                Codex::read_thread_titles_in_home(&codex_dir)
            };
            let listing = Codex::list_sessions_in_home(&codex_dir);
            for (sid, path) in listing.sessions {
                if let Some(mut row) = quick_inspect_codex_rollout(
                    &sid,
                    &path,
                    origin.clone(),
                    db_titles.get(&sid),
                    cage_anchor,
                ) {
                    apply_cloud_and_labels(&mut row, cloud_ids, labels);
                    out.push(row);
                }
            }
        }
    }

    // Grok
    if provider_filter.is_none_or(|f| matches_provider_filter("grok", f)) {
        let grok_dir = home_root.join(".grok");
        let grok_sessions = grok_dir.join("sessions");
        let ok_dir = if is_cage {
            is_real_dir_no_symlink(&grok_dir) && is_real_dir_no_symlink(&grok_sessions)
        } else {
            grok_sessions.is_dir()
        };
        if ok_dir {
            collect_grok_sessions(&grok_sessions, origin, cage_anchor, cloud_ids, labels, out);
        }
    }

    // Antigravity (`agy`)
    if provider_filter.is_none_or(|f| matches_provider_filter("antigravity", f)) {
        let gemini_dir = home_root.join(".gemini");
        let agy_dir = gemini_dir.join("antigravity-cli");
        let ok_dir = if is_cage {
            is_real_dir_no_symlink(&gemini_dir) && is_real_dir_no_symlink(&agy_dir)
        } else {
            agy_dir.is_dir()
        };
        if ok_dir {
            collect_agy_sessions(&agy_dir, origin, cage_anchor, cloud_ids, labels, out);
        }
    }

    // Attach workspace_id, pinned cage_home_root, and translate guest `/workspace` -> host project root.
    for row in &mut out[start_len..] {
        if let Some(anchor) = cage_anchor {
            row.cage_home_root = Some(anchor.to_path_buf());
        }
        if let Some(id) = ws_id {
            row.workspace_id = Some(id.to_string());
        }
        if host_ws_root.is_some() {
            row.workspace = map_guest_workspace_to_host(&row.workspace, host_ws_root);
        }
    }
}

fn apply_cloud_and_labels(
    row: &mut UnifiedSessionRow,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
) {
    if let Some(vid) = cloud_ids.get(&(row.provider.clone(), row.session_id.clone())) {
        row.in_cloud = true;
        row.vault_id = Some(vid.clone());
    }
    if let Some(lbl) = labels.labels.get(&row.label_key()) {
        if lbl.name.is_some() {
            row.custom_name = lbl.name.clone();
        }
        if lbl.pinned {
            row.pinned = true;
        }
    }
}

fn row_from_vault_summary(item: &VaultRecordSummary, origin: SessionOrigin) -> UnifiedSessionRow {
    let title = if item.encrypted {
        format!("[encrypted] {}", &item.vault_id[..item.vault_id.len().min(14)])
    } else if !item.title.trim().is_empty() {
        item.title.clone()
    } else {
        format!("{}/{}", item.provider, &item.logical_id)
    };
    let is_cloud = origin.is_cloud();
    UnifiedSessionRow {
        session_id: if !item.source_session_id.is_empty() {
            item.source_session_id.clone()
        } else {
            item.vault_id.clone()
        },
        provider: item.provider.clone(),
        origin,
        title,
        custom_name: None,
        workspace: item.workspace_hint.clone(),
        workspace_id: None,
        git_branch: item.git_branch.clone(),
        message_count: item.message_count.max(0) as usize,
        size_bytes: item.stored_bytes.max(0) as u64,
        updated_at: item.updated_at,
        pinned: item.pinned,
        encrypted: item.encrypted,
        in_cloud: is_cloud,
        vault_id: Some(item.vault_id.clone()),
        source_path: None,
        local_store_cache_dir: None,
        cage_home_root: None,
    }
}

/// Fast head+tail inspector for Claude Code JSONL transcripts (avoids parsing 200 MiB files!).
fn quick_inspect_claude_jsonl(
    session_id: &str,
    path: &Path,
    origin: SessionOrigin,
    cage_anchor: Option<&Path>,
) -> Option<UnifiedSessionRow> {
    let file = if let Some(anchor) = cage_anchor {
        crate::sandbox::open_regular_file_under_anchor(anchor, path).ok()?
    } else {
        File::open(path).ok()?
    };
    let meta = file.metadata().ok()?;
    let size_bytes = meta.len();
    if size_bytes == 0 {
        return None;
    }
    let updated_at = file_mtime_utc(&meta);
    let (head_lines, tail_lines) = read_head_and_tail_lines_from_file(file, 32, 64 * 1024).ok()?;

    let mut workspace = String::new();
    let mut git_branch = String::new();
    let mut custom_title = None;
    let mut ai_title = None;
    let mut away_title = None;
    let mut summary_title = None;
    let mut first_user = None;
    let mut msg_count = 0usize;

    for line in head_lines.iter().chain(tail_lines.iter()) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if workspace.is_empty() {
            if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
                workspace = c.to_string();
            }
        }
        if git_branch.is_empty() {
            if let Some(gb) = v.get("gitBranch").and_then(|x| x.as_str()) {
                if gb != "HEAD" {
                    git_branch = gb.to_string();
                }
            }
        }
        match v.get("type").and_then(|x| x.as_str()) {
            Some("custom-title") => {
                if let Some(t) = v.get("customTitle").and_then(|x| x.as_str()) {
                    custom_title = Some(t.to_string());
                }
            }
            Some("ai-title") => {
                if let Some(t) = v.get("aiTitle").and_then(|x| x.as_str()) {
                    ai_title = Some(t.to_string());
                }
            }
            Some("system")
                if v.get("subtype").and_then(|x| x.as_str()) == Some("away_summary") =>
            {
                if let Some(t) = v
                    .get("content")
                    .and_then(|x| x.as_str())
                    .or_else(|| v.get("summary").and_then(|x| x.as_str()))
                {
                    away_title = Some(truncate_title(t.lines().next().unwrap_or(t), 90));
                }
            }
            Some("summary") => {
                if let Some(t) = v.get("summary").and_then(|x| x.as_str()) {
                    summary_title = Some(t.to_string());
                }
            }
            Some("user") => {
                msg_count += 1;
                if first_user.is_none() {
                    if let Some(txt) = extract_quick_text(v.pointer("/message/content")) {
                        if !txt.trim().is_empty() {
                            first_user = Some(truncate_title(&txt, 90));
                        }
                    }
                }
            }
            Some("assistant") => {
                msg_count += 1;
            }
            _ => {}
        }
    }

    let title = custom_title
        .or(ai_title)
        .or(away_title)
        .or(summary_title)
        .or(first_user)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("claude/{}", &session_id[..session_id.len().min(12)]));

    Some(UnifiedSessionRow {
        session_id: session_id.to_string(),
        provider: "claude-code".to_string(),
        origin,
        title,
        custom_name: None,
        workspace,
        workspace_id: None,
        git_branch,
        message_count: msg_count,
        size_bytes,
        updated_at,
        pinned: false,
        encrypted: false,
        in_cloud: false,
        vault_id: None,
        source_path: Some(path.to_path_buf()),
        local_store_cache_dir: None,
        cage_home_root: None,
    })
}

/// Fast head+SQLite inspector for Codex rollouts (supports `.jsonl` and `.jsonl.zst`).
fn quick_inspect_codex_rollout(
    session_id: &str,
    path: &Path,
    origin: SessionOrigin,
    db_row: Option<&(String, String, bool)>,
    cage_anchor: Option<&Path>,
) -> Option<UnifiedSessionRow> {
    let file = if let Some(anchor) = cage_anchor {
        crate::sandbox::open_regular_file_under_anchor(anchor, path).ok()?
    } else {
        File::open(path).ok()?
    };
    let meta = file.metadata().ok()?;
    let size_bytes = meta.len();
    if size_bytes == 0 {
        return None;
    }
    let updated_at = file_mtime_utc(&meta);

    let mut title = db_row
        .map(|(t, _, _)| t.clone())
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_default();
    let mut workspace = db_row
        .map(|(_, c, _)| c.clone())
        .filter(|c| !c.trim().is_empty())
        .unwrap_or_default();
    let pinned = db_row.is_some_and(|(_, _, p)| *p);
    let mut git_branch = String::new();
    let mut msg_count = 0usize;

    if path.to_string_lossy().ends_with(".jsonl") {
        if let Ok((head, _)) = read_head_and_tail_lines_from_file(file, 28, 0) {
            for line in &head {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                match v.get("type").and_then(|x| x.as_str()) {
                    Some("session_meta") => {
                        if let Some(p) = v.get("payload") {
                            if workspace.is_empty() {
                                if let Some(c) = p.get("cwd").and_then(|x| x.as_str()) {
                                    workspace = c.to_string();
                                }
                            }
                            if git_branch.is_empty() {
                                if let Some(gb) = p.pointer("/git/branch").and_then(|x| x.as_str())
                                {
                                    git_branch = gb.to_string();
                                }
                            }
                        }
                    }
                    Some("event_msg") => {
                        if v.pointer("/payload/type").and_then(|x| x.as_str())
                            == Some("user_message")
                        {
                            msg_count += 1;
                            if title.is_empty() {
                                if let Some(m) =
                                    v.pointer("/payload/message").and_then(|x| x.as_str())
                                {
                                    title = truncate_title(m, 90);
                                }
                            }
                        }
                    }
                    Some("response_item") => {
                        if v.pointer("/payload/role").and_then(|x| x.as_str()) == Some("user") {
                            msg_count += 1;
                            if title.is_empty() {
                                if let Some(txt) =
                                    extract_quick_text(v.pointer("/payload/content"))
                                {
                                    title = truncate_title(&txt, 90);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if title.trim().is_empty() {
        title = format!("codex/{}", &session_id[..session_id.len().min(12)]);
    }

    Some(UnifiedSessionRow {
        session_id: session_id.to_string(),
        provider: "codex".to_string(),
        origin,
        title,
        custom_name: None,
        workspace,
        workspace_id: None,
        git_branch,
        message_count: msg_count,
        size_bytes,
        updated_at,
        pinned,
        encrypted: false,
        in_cloud: false,
        vault_id: None,
        source_path: Some(path.to_path_buf()),
        local_store_cache_dir: None,
        cage_home_root: None,
    })
}

fn collect_grok_sessions(
    sessions_root: &Path,
    origin: &SessionOrigin,
    cage_anchor: Option<&Path>,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    out: &mut Vec<UnifiedSessionRow>,
) {
    let Ok(groups) = fs::read_dir(sessions_root) else {
        return;
    };
    for grp in groups.flatten() {
        let gmeta = match fs::symlink_metadata(grp.path()) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => m,
            _ => continue,
        };
        let _ = gmeta;
        let Ok(sessions) = fs::read_dir(grp.path()) else {
            continue;
        };
        for sess in sessions.flatten() {
            let sdir = sess.path();
            if fs::symlink_metadata(&sdir)
                .map(|m| m.file_type().is_symlink() || !m.is_dir())
                .unwrap_or(true)
            {
                continue;
            }
            let updates = sdir.join("updates.jsonl");
            let meta = if let Some(anchor) = cage_anchor {
                match crate::sandbox::open_regular_file_under_anchor(anchor, &updates)
                    .and_then(|f| Ok(f.metadata()?))
                {
                    Ok(m) => m,
                    Err(_) => continue,
                }
            } else {
                match fs::symlink_metadata(&updates) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
                    _ => continue,
                }
            };
            let Some(sid) = sdir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let mut title = format!("grok/{}", &sid[..sid.len().min(12)]);
            let mut workspace = String::new();
            let mut msg_count = 0usize;
            let summary_path = sdir.join("summary.json");
            let summary_raw = if let Some(anchor) = cage_anchor {
                crate::sandbox::read_regular_file_under_anchor(anchor, &summary_path, 512 * 1024)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            } else {
                fs::read_to_string(&summary_path).ok()
            };
            if let Some(raw) = summary_raw {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(t) = v.get("title").and_then(|x| x.as_str()) {
                        if !t.trim().is_empty() {
                            title = t.to_string();
                        }
                    }
                    if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
                        workspace = c.to_string();
                    }
                    if let Some(n) = v.get("message_count").and_then(|x| x.as_u64()) {
                        msg_count = n as usize;
                    }
                }
            }
            let mut row = UnifiedSessionRow {
                session_id: sid.to_string(),
                provider: "grok".to_string(),
                origin: origin.clone(),
                title,
                custom_name: None,
                workspace,
                workspace_id: None,
                git_branch: String::new(),
                message_count: msg_count,
                size_bytes: meta.len(),
                updated_at: file_mtime_utc(&meta),
                pinned: false,
                encrypted: false,
                in_cloud: false,
                vault_id: None,
                source_path: Some(updates),
                local_store_cache_dir: None,
                cage_home_root: None,
            };
            apply_cloud_and_labels(&mut row, cloud_ids, labels);
            out.push(row);
        }
    }
}

fn collect_agy_sessions(
    agy_dir: &Path,
    origin: &SessionOrigin,
    cage_anchor: Option<&Path>,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    out: &mut Vec<UnifiedSessionRow>,
) {
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let brain_dir = agy_dir.join("brain");
    if is_real_dir_no_symlink(&brain_dir) {
        if let Ok(entries) = fs::read_dir(&brain_dir) {
            for entry in entries.flatten() {
                if fs::symlink_metadata(entry.path())
                    .map(|m| m.file_type().is_symlink() || !m.is_dir())
                    .unwrap_or(true)
                {
                    continue;
                }
                let Some(sid) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                    continue;
                };
                let transcript = entry
                    .path()
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                let file = if let Some(anchor) = cage_anchor {
                    match crate::sandbox::open_regular_file_under_anchor(anchor, &transcript) {
                        Ok(f) => f,
                        Err(_) => continue,
                    }
                } else {
                    match fs::symlink_metadata(&transcript) {
                        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                            match File::open(&transcript) {
                                Ok(f) => f,
                                Err(_) => continue,
                            }
                        }
                        _ => continue,
                    }
                };
                let Ok(meta) = file.metadata() else {
                    continue;
                };
                let mut title = format!("agy/{}", &sid[..sid.len().min(12)]);
                if let Ok((head, _)) = read_head_and_tail_lines_from_file(file, 12, 0) {
                    for line in head {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                            if v.get("source").and_then(|x| x.as_str()) == Some("USER_EXPLICIT") {
                                if let Some(c) = v.get("content").and_then(|x| x.as_str()) {
                                    let stripped = c
                                        .replace("<USER_REQUEST>", "")
                                        .replace("</USER_REQUEST>", "");
                                    let trimmed = stripped.trim();
                                    if !trimmed.is_empty() {
                                        title = truncate_title(trimmed, 90);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                seen_ids.insert(sid.clone());
                let mut row = UnifiedSessionRow {
                    session_id: sid,
                    provider: "antigravity".to_string(),
                    origin: origin.clone(),
                    title,
                    custom_name: None,
                    workspace: String::new(),
                    workspace_id: None,
                    git_branch: String::new(),
                    message_count: 0,
                    size_bytes: meta.len(),
                    updated_at: file_mtime_utc(&meta),
                    pinned: false,
                    encrypted: false,
                    in_cloud: false,
                    vault_id: None,
                    source_path: Some(transcript),
                    local_store_cache_dir: None,
                    cage_home_root: None,
                };
                apply_cloud_and_labels(&mut row, cloud_ids, labels);
                out.push(row);
            }
        }
    }

    // Also discover DB-only Antigravity conversations (`conversations/<uuid>.db`) that have no transcript yet!
    let conv_dir = agy_dir.join("conversations");
    if is_real_dir_no_symlink(&conv_dir) {
        if let Ok(entries) = fs::read_dir(&conv_dir) {
            for entry in entries.flatten() {
                let db_path = entry.path();
                if db_path.extension().and_then(|e| e.to_str()) != Some("db") {
                    continue;
                }
                let meta = if let Some(anchor) = cage_anchor {
                    match crate::sandbox::open_regular_file_under_anchor(anchor, &db_path)
                        .and_then(|f| Ok(f.metadata()?))
                    {
                        Ok(m) => m,
                        Err(_) => continue,
                    }
                } else {
                    match fs::symlink_metadata(&db_path) {
                        Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
                        _ => continue,
                    }
                };
                let Some(sid) = db_path.file_stem().and_then(|s| s.to_str()).map(ToOwned::to_owned) else {
                    continue;
                };
                if sid.is_empty() || seen_ids.contains(&sid) {
                    continue;
                }
                let mut row = UnifiedSessionRow {
                    session_id: sid.clone(),
                    provider: "antigravity".to_string(),
                    origin: origin.clone(),
                    title: format!("agy/{}", &sid[..sid.len().min(12)]),
                    custom_name: None,
                    workspace: String::new(),
                    workspace_id: None,
                    git_branch: String::new(),
                    message_count: 0,
                    size_bytes: meta.len(),
                    updated_at: file_mtime_utc(&meta),
                    pinned: false,
                    encrypted: false,
                    in_cloud: false,
                    vault_id: None,
                    source_path: Some(db_path),
                    local_store_cache_dir: None,
                    cage_home_root: None,
                };
                apply_cloud_and_labels(&mut row, cloud_ids, labels);
                out.push(row);
            }
        }
    }
}

fn read_head_and_tail_lines_from_file(
    mut file: File,
    head_limit: usize,
    tail_bytes: u64,
) -> Result<(Vec<String>, Vec<String>)> {
    let len = file.metadata()?.len();
    let mut head = Vec::new();
    {
        let reader = BufReader::new(&file);
        for line in reader.lines().take(head_limit) {
            if let Ok(l) = line {
                if !l.trim().is_empty() {
                    head.push(l);
                }
            }
        }
    }
    let mut tail = Vec::new();
    if tail_bytes > 0 && len > 0 {
        let start = len.saturating_sub(tail_bytes);
        if start > 0 {
            file.seek(SeekFrom::Start(start))?;
            let mut raw = String::new();
            let _ = file.read_to_string(&mut raw);
            // Skip partial first line after seek.
            for line in raw.lines().skip(1) {
                if !line.trim().is_empty() {
                    tail.push(line.to_string());
                }
            }
        }
    }
    Ok((head, tail))
}

fn extract_quick_text(val: Option<&serde_json::Value>) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    if let Some(arr) = v.as_array() {
        for item in arr {
            if let Some(t) = item
                .get("text")
                .or_else(|| item.get("input_text"))
                .and_then(|x| x.as_str())
            {
                if !t.trim().is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn file_mtime_utc(meta: &fs::Metadata) -> DateTime<Utc> {
    let secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
}

pub fn matches_provider_filter(provider: &str, filter: &str) -> bool {
    let p = provider.to_ascii_lowercase();
    let f = filter.trim().to_ascii_lowercase();
    match f.as_str() {
        "" | "all" => true,
        "cc" | "claude" | "claude-code" => p == "claude-code" || p == "claude",
        "cod" | "codex" => p == "codex",
        "agy" | "antigravity" => p == "antigravity",
        "grok" => p == "grok",
        "gmi" | "gemini" => p == "gemini",
        "opc" | "opencode" => p == "opencode",
        other => p == other,
    }
}

pub fn canonical_agent_name(target: &str) -> Result<&'static str> {
    match target.trim().to_ascii_lowercase().as_str() {
        "cc" | "claude" | "claude-code" => Ok("claude"),
        "cod" | "codex" => Ok("codex"),
        "agy" | "antigravity" => Ok("agy"),
        "grok" => Ok("grok"),
        other => bail!("unsupported launch target `{other}` (expected claude, codex, agy, or grok)"),
    }
}

pub fn provider_slug_for_agent(agent: &str) -> &'static str {
    match agent {
        "claude" | "claude-code" | "cc" => "claude-code",
        "codex" | "cod" => "codex",
        "agy" | "antigravity" => "antigravity",
        "grok" => "grok",
        _ => "codex",
    }
}

// ---------------------------------------------------------------------------
// Cage-Native Session Resolution, Conversion & Materialization
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PreparedResume {
    pub target_agent: &'static str,
    pub target_session_id: String,
    pub native_resume_args: Vec<String>,
    pub target_workspace: PathBuf,
    pub written_paths: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Reads a session from a local file OR downloads & unpacks it from Berth Cloud / Local Store,
/// converts it to `target_agent` (or hydrates natively), rewrites workspace to `target_workspace`,
/// and writes directly into `target_cage_home` (refusing symlinks!).
pub fn materialize_session_into_cage(
    paths: &BerthPaths,
    row: &UnifiedSessionRow,
    target_agent: &'static str,
    target_workspace: &Path,
    target_cage_home: &AccountCageHome,
    _visible_home_in_sandbox: &Path,
    decryption: &BundleDecryption,
) -> Result<PreparedResume> {
    let native_resume_args_for = |agent: &str, sid: &str| -> Vec<String> {
        match agent {
            "claude" => vec!["--resume".to_string(), sid.to_string()],
            "codex" => vec!["resume".to_string(), sid.to_string()],
            "agy" => vec!["--conversation".to_string(), sid.to_string()],
            "grok" => vec!["--resume".to_string(), sid.to_string()],
            _ => vec![],
        }
    };

    // Same-agent resume of a session ALREADY residing in THIS exact target cage home:
    // verify non-symlink containment via kernel-pinned `open_regular_file_under_anchor` first!
    if let Some(ref src) = row.source_path {
        if src.starts_with(&target_cage_home.home_dir)
            && canonical_agent_name(&row.provider).ok() == Some(target_agent)
            && crate::sandbox::open_regular_file_under_anchor(&target_cage_home.home_dir, src)
                .is_ok()
        {
            return Ok(PreparedResume {
                target_agent,
                target_session_id: row.session_id.clone(),
                native_resume_args: native_resume_args_for(target_agent, &row.session_id),
                target_workspace: target_workspace.to_path_buf(),
                written_paths: vec![src.clone()],
                warnings: Vec::new(),
            });
        }
    }

    let mut canonical = load_canonical_session(paths, row, decryption)?;
    if canonical.messages.is_empty() {
        bail!(
            "refusing to materialize empty session `{}` ({} -> {}): source transcript yielded 0 conversational messages",
            row.session_id,
            row.provider,
            target_agent
        );
    }
    canonical.workspace = Some(target_workspace.to_path_buf());

    let opts = WriteOptions { force: false };
    let written = match target_agent {
        "claude" => ClaudeCode.write_session_to_cage_home(
            &target_cage_home.home_dir,
            &canonical,
            &opts,
        )?,
        "codex" => Codex.write_session_to_cage_home_with_provider(
            &target_cage_home.home_dir,
            &canonical,
            "berth",
        )?,
        "agy" => crate::providers::antigravity::Antigravity.write_session_to_cage_home(
            &target_cage_home.home_dir,
            &canonical,
            &opts,
        )?,
        other => {
            bail!(
                "isolated cage materialization is not yet supported for target agent `{other}` (refusing to write into host home)"
            );
        }
    };

    let native_resume_args = native_resume_args_for(target_agent, &written.session_id);

    Ok(PreparedResume {
        target_agent,
        target_session_id: written.session_id,
        native_resume_args,
        target_workspace: target_workspace.to_path_buf(),
        written_paths: written.paths,
        warnings: written.warnings,
    })
}

/// Parsed explicit session-resume argument extracted from raw agent CLI args.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitResumeArg {
    pub session_id: String,
    pub token_index: usize,
    pub inline_prefix: Option<String>,
}

/// Extracts an explicit resume session ID argument from raw CLI arguments for
/// `claude`, `codex`, `agy`, or `grok` (leaving interactive pickers like bare
/// `--resume` or `codex resume --last` untouched).
pub fn extract_explicit_resume_arg(
    canonical_agent: &str,
    args: &[String],
) -> Option<ExplicitResumeArg> {
    let parse_flag_with_value = |flags_with_values: &[&str],
                                 target_flags: &[&str],
                                 args: &[String]|
     -> Option<ExplicitResumeArg> {
        let mut i = 0usize;
        while i < args.len() {
            let tok = args[i].as_str();
            if tok == "--" {
                break;
            }
            for &flag in target_flags {
                if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
                    if !rest.is_empty() && !rest.starts_with('-') {
                        return Some(ExplicitResumeArg {
                            session_id: rest.to_string(),
                            token_index: i,
                            inline_prefix: Some(format!("{flag}=")),
                        });
                    }
                    return None;
                }
                if tok == flag {
                    let next = args.get(i + 1).map(String::as_str)?;
                    if !next.is_empty() && !next.starts_with('-') {
                        return Some(ExplicitResumeArg {
                            session_id: next.to_string(),
                            token_index: i + 1,
                            inline_prefix: None,
                        });
                    }
                    return None;
                }
            }
            if flags_with_values.contains(&tok) {
                i += 2;
                continue;
            }
            i += 1;
        }
        None
    };

    match canonical_agent {
        "claude" => parse_flag_with_value(
            &[
                "--prompt",
                "--model",
                "--fallback-model",
                "--append-system-prompt",
                "--system-prompt",
                "--add-dir",
                "--permission-mode",
                "--output-format",
                "--input-format",
                "--max-turns",
                "--effort",
                "--mcp-config",
                "--settings",
                "--session-id",
                "--allowedTools",
                "--disallowedTools",
                "--tools",
            ],
            &["--resume", "-r"],
            args,
        ),
        "grok" => parse_flag_with_value(
            &["-p", "--prompt", "--model", "--cwd", "--max-turns"],
            &["--resume", "-r"],
            args,
        ),
        "agy" => parse_flag_with_value(
            &["-p", "--prompt", "--model", "--effort", "--cwd", "--workspace"],
            &["--conversation"],
            args,
        ),
        "codex" => {
            const CODEX_VAL_FLAGS: &[&str] = &[
                "-c",
                "--config",
                "-m",
                "--model",
                "-p",
                "--profile",
                "-C",
                "--cd",
                "-s",
                "--sandbox",
                "-a",
                "--ask-for-approval",
                "--add-dir",
                "-i",
                "--image",
                "-o",
                "--output-last-message",
                "--enable",
                "--disable",
                "--color",
                "--local-provider",
            ];
            let mut i = 0usize;
            let mut saw_exec = false;
            let mut resume_idx: Option<usize> = None;
            while i < args.len() {
                let tok = args[i].as_str();
                if tok == "--" {
                    return None;
                }
                if CODEX_VAL_FLAGS.contains(&tok) {
                    i += 2;
                    continue;
                }
                if tok.starts_with('-') {
                    i += 1;
                    continue;
                }
                if tok == "resume" {
                    resume_idx = Some(i);
                    break;
                }
                if tok == "exec" && !saw_exec {
                    saw_exec = true;
                    i += 1;
                    continue;
                }
                return None;
            }
            let start = resume_idx? + 1;
            let mut j = start;
            let mut first_pos: Option<(usize, String)> = None;
            while j < args.len() {
                let tok = args[j].as_str();
                if tok == "--" {
                    break;
                }
                if tok == "--last" {
                    return None;
                }
                if CODEX_VAL_FLAGS.contains(&tok) {
                    j += 2;
                    continue;
                }
                if tok.starts_with('-') {
                    j += 1;
                    continue;
                }
                if first_pos.is_none() && !tok.is_empty() {
                    first_pos = Some((j, tok.to_string()));
                }
                j += 1;
            }
            first_pos.map(|(token_index, session_id)| ExplicitResumeArg {
                session_id,
                token_index,
                inline_prefix: None,
            })
        }
        _ => None,
    }
}

/// Replaces ONLY the matched session ID token in `args`, preserving all other flags and prompts.
pub fn rewrite_explicit_resume_arg(
    args: &[String],
    found: &ExplicitResumeArg,
    new_session_id: &str,
) -> Vec<String> {
    let mut out = args.to_vec();
    if let Some(slot) = out.get_mut(found.token_index) {
        *slot = match &found.inline_prefix {
            Some(prefix) => format!("{prefix}{new_session_id}"),
            None => new_session_id.to_string(),
        };
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CageSessionLookup {
    Exact,
    UniquePrefix(String),
    Ambiguous(usize),
    NotFound,
}

fn resolve_cage_session_id_in_rows(
    rows: &[UnifiedSessionRow],
    requested_id: &str,
) -> CageSessionLookup {
    if rows.iter().any(|r| r.session_id == requested_id) {
        return CageSessionLookup::Exact;
    }
    if requested_id.len() >= 8 {
        let mut unique_matches: std::collections::BTreeSet<&str> =
            std::collections::BTreeSet::new();
        for r in rows {
            if r.session_id.starts_with(requested_id) {
                unique_matches.insert(r.session_id.as_str());
            }
        }
        return match unique_matches.len() {
            0 => CageSessionLookup::NotFound,
            1 => CageSessionLookup::UniquePrefix(
                unique_matches.into_iter().next().unwrap_or_default().to_string(),
            ),
            n => CageSessionLookup::Ambiguous(n),
        };
    }
    CageSessionLookup::NotFound
}

/// Checks whether `requested_id` already resides inside `account_home`: exact match first,
/// then unique or ambiguous >=8-char prefix match.
pub fn resolve_cage_session_id(
    account_home: &AccountCageHome,
    canonical_agent: &str,
    requested_id: &str,
) -> CageSessionLookup {
    let slug = provider_slug_for_agent(canonical_agent);
    let mut rows = Vec::new();
    let empty_cloud = std::collections::HashMap::new();
    let empty_labels = SessionLabelsStore::default();
    collect_provider_homes(
        &account_home.home_dir,
        &SessionOrigin::Cage(account_home.account_key.clone()),
        None,
        None,
        Some(slug),
        &empty_cloud,
        &empty_labels,
        &mut rows,
    );
    resolve_cage_session_id_in_rows(&rows, requested_id)
}

#[derive(Debug)]
pub enum HostSessionMatch<'a> {
    NotFound,
    Unique(&'a UnifiedSessionRow),
    Ambiguous(usize),
}

/// Matches a requested session ID strictly against `SessionOrigin::Host` rows for
/// `canonical_agent`: exact match first, falling back to a unique >=8-char prefix match.
pub fn resolve_unique_host_session<'a>(
    rows: &'a [UnifiedSessionRow],
    canonical_agent: &str,
    requested_id: &str,
) -> HostSessionMatch<'a> {
    let host_rows: Vec<&UnifiedSessionRow> = rows
        .iter()
        .filter(|r| {
            matches!(r.origin, SessionOrigin::Host)
                && canonical_agent_name(&r.provider).ok() == Some(canonical_agent)
        })
        .collect();
    let exact: Vec<&UnifiedSessionRow> = host_rows
        .iter()
        .copied()
        .filter(|r| r.session_id == requested_id)
        .collect();
    if exact.len() == 1 {
        return HostSessionMatch::Unique(exact[0]);
    }
    if exact.len() > 1 {
        return HostSessionMatch::Ambiguous(exact.len());
    }
    if requested_id.len() >= 8 {
        let prefix: Vec<&UnifiedSessionRow> = host_rows
            .iter()
            .copied()
            .filter(|r| r.session_id.starts_with(requested_id))
            .collect();
        if prefix.len() == 1 {
            return HostSessionMatch::Unique(prefix[0]);
        }
        if prefix.len() > 1 {
            return HostSessionMatch::Ambiguous(prefix.len());
        }
    }
    HostSessionMatch::NotFound
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoHostResumeOutcome {
    Unchanged,
    ExpandedCagePrefix {
        source_prefix: String,
        target_session_id: String,
        rewritten_args: Vec<String>,
    },
    Imported {
        source_session_id: String,
        target_session_id: String,
        rewritten_args: Vec<String>,
        warnings: Vec<String>,
    },
    Ambiguous {
        requested_id: String,
        match_count: usize,
    },
    SkippedWithWarning {
        requested_id: String,
        reason: String,
    },
}

#[allow(clippy::too_many_arguments)]
fn auto_import_host_resume_with_rows(
    paths: &BerthPaths,
    canonical_agent: &str,
    current_args: &[String],
    found: &ExplicitResumeArg,
    rows: &[UnifiedSessionRow],
    guest_cwd: &Path,
    account_home: &AccountCageHome,
    real_home: &Path,
) -> AutoHostResumeOutcome {
    let Ok(target_agent) = canonical_agent_name(canonical_agent) else {
        return AutoHostResumeOutcome::Unchanged;
    };
    match resolve_unique_host_session(rows, target_agent, &found.session_id) {
        HostSessionMatch::NotFound => AutoHostResumeOutcome::Unchanged,
        HostSessionMatch::Ambiguous(match_count) => AutoHostResumeOutcome::Ambiguous {
            requested_id: found.session_id.clone(),
            match_count,
        },
        HostSessionMatch::Unique(matched_row) => {
            match materialize_session_into_cage(
                paths,
                matched_row,
                target_agent,
                guest_cwd,
                account_home,
                real_home,
                &BundleDecryption::None,
            ) {
                Ok(prepared) => {
                    let rewritten_args = rewrite_explicit_resume_arg(
                        current_args,
                        found,
                        &prepared.target_session_id,
                    );
                    AutoHostResumeOutcome::Imported {
                        source_session_id: matched_row.session_id.clone(),
                        target_session_id: prepared.target_session_id,
                        rewritten_args,
                        warnings: prepared.warnings,
                    }
                }
                Err(err) => AutoHostResumeOutcome::SkippedWithWarning {
                    requested_id: found.session_id.clone(),
                    reason: err.to_string(),
                },
            }
        }
    }
}

/// H1 auto-sanitized host session resume: when `current_args` specifies an explicit resume
/// session ID that does NOT already live inside `account_home`, locates a unique matching
/// `SessionOrigin::Host` session locally (`include_cloud = false`), materializes a fresh,
/// sanitized copy strictly into `account_home` (never writing to host), and rewrites ONLY
/// the session ID token in `current_args`.
pub fn auto_import_host_resume_if_needed(
    paths: &BerthPaths,
    canonical_agent: &str,
    current_args: &[String],
    guest_cwd: &Path,
    account_home: &AccountCageHome,
    real_home: &Path,
) -> AutoHostResumeOutcome {
    let Some(found) = extract_explicit_resume_arg(canonical_agent, current_args) else {
        return AutoHostResumeOutcome::Unchanged;
    };
    match resolve_cage_session_id(account_home, canonical_agent, &found.session_id) {
        CageSessionLookup::Exact => return AutoHostResumeOutcome::Unchanged,
        CageSessionLookup::UniquePrefix(full_id) => {
            let rewritten_args = rewrite_explicit_resume_arg(current_args, &found, &full_id);
            return AutoHostResumeOutcome::ExpandedCagePrefix {
                source_prefix: found.session_id,
                target_session_id: full_id,
                rewritten_args,
            };
        }
        CageSessionLookup::Ambiguous(match_count) => {
            return AutoHostResumeOutcome::Ambiguous {
                requested_id: found.session_id,
                match_count,
            };
        }
        CageSessionLookup::NotFound => {}
    }
    let provider_slug = provider_slug_for_agent(canonical_agent);
    let discovered = discover_unified_sessions(paths, false, Some(provider_slug));
    auto_import_host_resume_with_rows(
        paths,
        canonical_agent,
        current_args,
        &found,
        &discovered.rows,
        guest_cwd,
        account_home,
        real_home,
    )
}

fn safe_staged_id_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(96)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "session".to_string()
    } else {
        cleaned
    }
}

/// Stages a single session file strictly inside a `0700` private `TempDir` with `0600` file
/// permissions (independent of host umask `022`), preserving provider-expected subdirectory
/// structure so Antigravity DB-only (`conversations/<id>.db`) and direct transcript
/// (`brain/<id>/.system_generated/logs/transcript.jsonl`) lookups stay strictly confined
/// inside the private staging root AND derive the authoritative session ID cleanly!
fn stage_private_session_file(
    tmp_root: &Path,
    provider_slug: &str,
    authoritative_id: &str,
    fname: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    let staged_dir = if provider_slug == "antigravity" && fname.ends_with(".jsonl") {
        let sid_seg = safe_staged_id_segment(authoritative_id);
        tmp_root
            .join("staged")
            .join("brain")
            .join(sid_seg)
            .join(".system_generated")
            .join("logs")
    } else {
        tmp_root.join("staged").join("conversations")
    };
    crate::sandbox::create_private_dir_all_0700(&staged_dir)?;
    let staged = staged_dir.join(fname);
    crate::sandbox::write_private_file_0600(&staged, bytes)?;
    Ok(staged)
}

fn read_local_row_canonical(row: &UnifiedSessionRow) -> Result<Option<CanonicalSession>> {
    // Only read live local files when the resolved row actually originates from Host or Cage!
    // For writable Cage homes, pin EVERY intermediate directory and the leaf via kernel `dir_fd`
    // (`O_DIRECTORY|O_NOFOLLOW` + `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`) and stage into a host-owned
    // private `0700`/`0600` tempdir before passing to `provider.read_session` so no cage symlink,
    // FIFO, umask exposure, or TOCTOU swap can EVER leak or redirect host reads!
    if matches!(row.origin, SessionOrigin::Cage(_)) {
        if let Some(ref src) = row.source_path {
            let anchor = row.cage_home_root.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "cage session `{}` lacks pinned cage_home_root; refresh session list and retry",
                    row.session_id
                )
            })?;
            let bytes = crate::sandbox::read_regular_file_under_anchor(
                anchor,
                src,
                crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
            )?;
            let tmp = crate::sandbox::create_private_tempdir("berth-cage-src-")?;
            let fname = src
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("session.jsonl");
            let staged = stage_private_session_file(
                tmp.path(),
                &row.provider,
                &row.session_id,
                fname,
                &bytes,
            )?;
            let mut sess = read_canonical_file(&row.provider, &staged)?;
            if !row.session_id.is_empty()
                && (row.provider == "antigravity"
                    || sess.session_id.is_empty()
                    || sess.session_id.starts_with("berth-")
                    || matches!(sess.session_id.as_str(), "transcript" | "unknown" | "session"))
            {
                sess.session_id = row.session_id.clone();
            }
            return Ok(Some(sess));
        }
    }
    if matches!(row.origin, SessionOrigin::Host) {
        if let Some(ref src) = row.source_path {
            if src.is_file() {
                return Ok(Some(read_canonical_file(&row.provider, src)?));
            }
        }
    }
    Ok(None)
}

pub fn load_canonical_session(
    paths: &BerthPaths,
    row: &UnifiedSessionRow,
    decryption: &BundleDecryption,
) -> Result<CanonicalSession> {
    if let Some(sess) = read_local_row_canonical(row)? {
        return Ok(sess);
    }
    // Download from Berth Cloud Vault or read strictly from the matching local store partition.
    let vid = row
        .vault_id
        .as_deref()
        .unwrap_or(&row.session_id);
    let unpacked: UnpackedBundle = match &row.origin {
        SessionOrigin::CloudVault(_) => berth_vault_download(paths, vid, decryption)?.1,
        SessionOrigin::LocalStore(store_label) => {
            let dir = row.local_store_cache_dir.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "local vault bundle `{vid}` from store `{store_label}` has no bound cache directory; refresh session list and retry"
                )
            })?;
            local_dir_get_bundle(dir, vid, decryption)?.1
        }
        _ => berth_vault_download(paths, vid, decryption)?.1,
    };

    let tmp = crate::sandbox::create_private_tempdir("berth-unpack-")?;
    let primary = unpacked
        .manifest
        .files
        .iter()
        .find(|f| f.role == "transcript")
        .or_else(|| unpacked.manifest.files.first())
        .context("unpacked bundle contains no files")?;
    let bytes = unpacked
        .files
        .get(&primary.rel_path)
        .context("primary file bytes missing from unpacked bundle")?;
    let fname = Path::new(&primary.rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("session.jsonl");
    let staged_file = stage_private_session_file(
        tmp.path(),
        &unpacked.manifest.provider,
        &unpacked.manifest.source_session_id,
        fname,
        bytes,
    )?;
    let mut sess = read_canonical_file(&unpacked.manifest.provider, &staged_file)?;
    if !unpacked.manifest.source_session_id.is_empty()
        && (unpacked.manifest.provider == "antigravity"
            || sess.session_id.is_empty()
            || sess.session_id.starts_with("berth-")
            || matches!(sess.session_id.as_str(), "transcript" | "unknown" | "session"))
    {
        sess.session_id = unpacked.manifest.source_session_id.clone();
    }
    if sess.title.is_none() && !unpacked.manifest.title.is_empty() {
        sess.title = Some(unpacked.manifest.title);
    }
    Ok(sess)
}

fn read_canonical_file(provider_slug: &str, path: &Path) -> Result<CanonicalSession> {
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        anyhow::bail!("refusing to read symlinked session file {}", path.display());
    }
    // Support zstd-compressed Codex rollouts transparently with strict anti-zip-bomb cap
    // and private `0700`/`0600` staging independent of process umask!
    if provider_slug == "codex" && path.to_string_lossy().ends_with(".jsonl.zst") {
        let compressed = crate::vault_sync::read_regular_file_no_symlink(path)?;
        let decoded = crate::bundle::decompress_zstd_bounded(
            &compressed,
            crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
        )
        .with_context(|| format!("bounded decompress zstd rollout {}", path.display()))?;
        let tmp = crate::sandbox::create_private_tempdir("berth-zst-")?;
        let out = tmp.path().join("rollout.jsonl");
        crate::sandbox::write_private_file_0600(&out, &decoded)?;
        return Codex.read_session(&out);
    }
    let registry = ProviderRegistry::default_registry();
    let provider = registry
        .find_by_alias(provider_slug)
        .ok_or_else(|| anyhow::anyhow!("unsupported provider `{provider_slug}`"))?;
    provider.read_session(path)
}

/// Produces a compact preview of the last few conversational turns for the `bh ls` preview pane.
pub fn preview_session_tail(row: &UnifiedSessionRow, max_turns: usize) -> Vec<String> {
    let mut out = vec![
        format!("Title:     {}", row.display_title()),
        format!(
            "Provider:  {}  |  Origin: {}  |  Size: {}",
            row.provider,
            row.origin.short_tag(),
            format_bytes_human(row.size_bytes as i64)
        ),
        format!("ID:        {}", row.session_id),
        format!(
            "Workspace: {}",
            if row.workspace.is_empty() { "-" } else { &row.workspace }
        ),
    ];
    if !row.git_branch.is_empty() {
        out.push(format!("Branch:    {}", row.git_branch));
    }
    if let Some(ref vid) = row.vault_id {
        out.push(format!(
            "Cloud:     {} {}",
            vid,
            if row.encrypted { "(E2EE)" } else { "(redacted)" }
        ));
    }
    out.push(String::new());
    if row.source_path.is_some() {
        if let Ok(Some(sess)) = read_local_row_canonical(row) {
            let start = sess.messages.len().saturating_sub(max_turns);
            for msg in &sess.messages[start..] {
                out.push(format_preview_turn(msg));
            }
        }
    } else if row.encrypted {
        out.push("[Encrypted in Cloud Vault — press Enter or `c` to decrypt & resume]".into());
    } else {
        out.push("[Stored in Cloud Vault — press Enter or `c` to download & resume]".into());
    }
    out
}

fn format_preview_turn(msg: &CanonicalMessage) -> String {
    let role = match msg.role {
        MessageRole::User => "USER",
        MessageRole::Assistant => "ASST",
        MessageRole::Tool => "TOOL",
        MessageRole::System => "SYS ",
        MessageRole::Other(_) => "MSG ",
    };
    let snippet = sanitize_terminal_text(&truncate_title(&msg.content, 110));
    format!("  [{role}] {snippet}")
}

// ---------------------------------------------------------------------------
// Pure-Rust Cross-Platform Interactive TUI (`bh ls`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum TuiAction {
    Quit,
    Resume {
        row: UnifiedSessionRow,
        target_agent: &'static str,
    },
}

fn restore_terminal_best_effort() {
    let _ = terminal::disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, cursor::Show, LeaveAlternateScreen);
}

/// Runs the cross-platform `bh ls` command:
/// - Non-TTY or `--json`: prints deterministic table or JSON immediately.
/// - Interactive TTY: launches pure-Rust `crossterm` TUI with live fuzzy search, agent filter,
///   preview pane, one-key Berth Cloud Vault upload (`u`), rename (`n`), pin (`p`), delete (`d`),
///   native resume (`Enter`), and cross-agent convert & resume (`c`).
fn compute_workspace_id_for_cwd(paths: &BerthPaths, cwd: &Path) -> Option<String> {
    let real_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let config_dir = paths
        .config_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let guard = crate::host_mounts::SensitivePathGuard::new(
        &real_home,
        &paths.state_dir,
        &config_dir,
        &[],
    );
    crate::host_mounts::resolve_workspace_plan(cwd, &guard)
        .ok()
        .map(|p| p.workspace_id)
}

fn row_matches_workspace(r: &UnifiedSessionRow, cwd_key: &str, cwd_ws_id: Option<&str>) -> bool {
    // When BOTH row and current workspace have known canonical workspace IDs, compare strictly by ID
    // (never falling through to case-folded string equality or directory prefix matching!).
    if let (Some(row_ws_id), Some(target_ws_id)) = (r.workspace_id.as_deref(), cwd_ws_id) {
        return row_ws_id == target_ws_id;
    }
    if !r.workspace.is_empty() {
        let rk = normalize_workspace_key(&r.workspace);
        if rk == cwd_key {
            return true;
        }
        // Also match sessions from subdirectories inside the same project root when no workspace ID exists.
        if !cwd_key.is_empty() && !rk.is_empty() && rk.starts_with(&format!("{cwd_key}/")) {
            return true;
        }
    }
    false
}

pub fn run_ls_command(
    paths: &BerthPaths,
    all_workspaces: bool,
    workspace_dir: Option<&Path>,
    provider_filter: Option<&str>,
    query_filter: Option<&str>,
    cloud_only: bool,
    json_mode: bool,
) -> Result<TuiAction> {
    let cwd = workspace_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let cwd_key = normalize_workspace_key(&cwd.to_string_lossy());
    let cwd_ws_id = compute_workspace_id_for_cwd(paths, &cwd);

    let discovery = discover_unified_sessions(paths, true, provider_filter);
    let initial_rows: Vec<UnifiedSessionRow> = discovery
        .rows
        .into_iter()
        .filter(|r| {
            if cloud_only && !r.in_cloud && !r.origin.is_cloud() {
                return false;
            }
            if let Some(q) = query_filter {
                if !row_matches_query(r, q) {
                    return false;
                }
            }
            if !all_workspaces {
                row_matches_workspace(r, &cwd_key, cwd_ws_id.as_deref())
            } else {
                true
            }
        })
        .collect();

    if json_mode {
        let out = serde_json::json!({
            "workspace": cwd.display().to_string(),
            "all_workspaces": all_workspaces,
            "cloud_online": discovery.cloud_online,
            "quota": discovery.quota,
            "sessions": initial_rows,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(TuiAction::Quit);
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        print_plain_table(&initial_rows, discovery.quota.as_ref(), all_workspaces, &cwd);
        return Ok(TuiAction::Quit);
    }

    run_interactive_tui(
        paths,
        cwd,
        cwd_key,
        all_workspaces,
        cloud_only,
        provider_filter.map(ToOwned::to_owned),
        query_filter.unwrap_or("").to_string(),
    )
}

fn print_plain_table(
    rows: &[UnifiedSessionRow],
    quota: Option<&BerthQuotaInfo>,
    all_workspaces: bool,
    cwd: &Path,
) {
    if let Some(q) = quota {
        println!(
            "Berth Vault: {}  ({} snapshots)",
            render_quota_bar(q.used_bytes, q.quota_bytes, 20),
            q.item_count
        );
    }
    println!(
        "Scope: {}  ({} sessions)",
        if all_workspaces {
            "all workspaces".to_string()
        } else {
            cwd.display().to_string()
        },
        rows.len()
    );
    if rows.is_empty() {
        println!("  (no matching sessions; pass `-a` to list all workspaces)");
        return;
    }
    println!(
        "{:<4} {:<7} {:<12} {:<5} {:<16} {:<10} {}",
        "#", "AGENT", "ORIGIN", "CLOUD", "UPDATED", "SIZE", "TITLE"
    );
    for (idx, r) in rows.iter().enumerate() {
        let local_ts: DateTime<Local> = r.updated_at.into();
        let pin = if r.pinned { "*" } else { " " };
        let cloud = if r.encrypted {
            "LOCK"
        } else if r.in_cloud || r.origin.is_cloud() {
            "SYNC"
        } else {
            "-"
        };
        println!(
            "{:<4} {:<7} {:<12} {:<5} {:<16} {:<10} {}{}",
            idx + 1,
            r.short_provider(),
            truncate_title(&r.origin.short_tag(), 12),
            cloud,
            local_ts.format("%Y-%m-%d %H:%M"),
            format_bytes_human(r.size_bytes as i64),
            pin,
            truncate_title(&r.display_title(), 64),
        );
    }
}

fn row_matches_query(r: &UnifiedSessionRow, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let hay = format!(
        "{} {} {} {} {} {}",
        r.display_title(),
        r.provider,
        r.session_id,
        r.workspace,
        r.git_branch,
        r.origin.short_tag()
    )
    .to_ascii_lowercase();
    q.split_whitespace().all(|tok| hay.contains(tok))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TuiInputMode {
    Normal,
    Search,
    Rename,
    ConvertTarget,
    ConfirmDelete,
}

fn run_interactive_tui(
    paths: &BerthPaths,
    cwd: PathBuf,
    cwd_key: String,
    mut all_workspaces: bool,
    mut cloud_only: bool,
    initial_provider: Option<String>,
    mut search_query: String,
) -> Result<TuiAction> {
    // Install panic hook BEFORE enabling raw mode (critical because Cargo release has panic="abort"!).
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_best_effort();
        prev_hook(info);
    }));

    terminal::enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, cursor::Hide)?;

    let cwd_ws_id = compute_workspace_id_for_cwd(paths, &cwd);
    let mut discovery = discover_unified_sessions(paths, true, None);
    let providers_cycle = ["all", "claude", "codex", "agy", "grok"];
    let mut provider_idx = initial_provider
        .as_deref()
        .and_then(|p| {
            providers_cycle
                .iter()
                .enumerate()
                .skip(1)
                .find_map(|(i, x)| matches_provider_filter(p, x).then_some(i))
        })
        .unwrap_or(0);
    let mut selected: usize = 0;
    let mut show_preview = false;
    let mut mode = TuiInputMode::Normal;
    let mut input_buf = String::new();
    let mut status_msg = discovery
        .cloud_error
        .clone()
        .map(|e| format!("Cloud offline: {e}"))
        .unwrap_or_else(|| "Ready — / search · f agent · a scope · u upload · c convert · i preview · Enter resume".into());

    let berth_cfg: Option<BerthConfig> = load_config(paths).ok().flatten();
    let result: Result<TuiAction> = loop {
        let active_provider = providers_cycle[provider_idx];
        let filtered: Vec<UnifiedSessionRow> = discovery
            .rows
            .iter()
            .filter(|r| {
                if active_provider != "all" && !matches_provider_filter(&r.provider, active_provider) {
                    return false;
                }
                if cloud_only && !r.in_cloud && !r.origin.is_cloud() {
                    return false;
                }
                if !all_workspaces && !row_matches_workspace(r, &cwd_key, cwd_ws_id.as_deref()) {
                    return false;
                }
                row_matches_query(r, &search_query)
            })
            .cloned()
            .collect();

        if selected >= filtered.len() {
            selected = filtered.len().saturating_sub(1);
        }

        if let Err(e) = render_tui_frame(
            &mut stdout,
            &filtered,
            selected,
            discovery.quota.as_ref(),
            active_provider,
            all_workspaces,
            cloud_only,
            &cwd,
            &search_query,
            show_preview,
            &mode,
            &input_buf,
            &status_msg,
        ) {
            break Err(e);
        }

        if !event::poll(Duration::from_millis(250)).unwrap_or(false) {
            continue;
        }
        let Ok(ev) = event::read() else {
            continue;
        };
        let Event::Key(KeyEvent { code, modifiers, .. }) = ev else {
            continue;
        };
        if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            break Ok(TuiAction::Quit);
        }

        match mode {
            TuiInputMode::Search => match code {
                KeyCode::Esc | KeyCode::Enter => mode = TuiInputMode::Normal,
                KeyCode::Backspace => {
                    search_query.pop();
                    selected = 0;
                }
                KeyCode::Char(ch) => {
                    search_query.push(ch);
                    selected = 0;
                }
                _ => {}
            },
            TuiInputMode::Rename => match code {
                KeyCode::Esc => {
                    mode = TuiInputMode::Normal;
                    input_buf.clear();
                }
                KeyCode::Backspace => {
                    input_buf.pop();
                }
                KeyCode::Char(ch) => input_buf.push(ch),
                KeyCode::Enter => {
                    if let Some(row) = filtered.get(selected) {
                        let new_name = input_buf.trim().to_string();
                        let mut lbls = load_session_labels(paths);
                        let entry = lbls.labels.entry(row.label_key()).or_default();
                        entry.name = if new_name.is_empty() { None } else { Some(new_name.clone()) };
                        let _ = save_session_labels(paths, &lbls);
                        if let Some(ref vid) = row.vault_id {
                            if !row.encrypted && !new_name.is_empty() {
                                let _ = berth_vault_patch(paths, vid, Some(&new_name), None, None);
                            }
                        }
                        discovery = discover_unified_sessions(paths, true, None);
                        status_msg = format!("Renamed session {}", row.session_id);
                    }
                    input_buf.clear();
                    mode = TuiInputMode::Normal;
                }
                _ => {}
            },
            TuiInputMode::ConvertTarget => match code {
                KeyCode::Esc => mode = TuiInputMode::Normal,
                KeyCode::Char('1') | KeyCode::Char('c') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume { row, target_agent: "claude" });
                    }
                }
                KeyCode::Char('2') | KeyCode::Char('x') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume { row, target_agent: "codex" });
                    }
                }
                KeyCode::Char('3') | KeyCode::Char('a') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume { row, target_agent: "agy" });
                    }
                }
                KeyCode::Char('4') | KeyCode::Char('g') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume { row, target_agent: "grok" });
                    }
                }
                _ => {}
            },
            TuiInputMode::ConfirmDelete => match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(row) = filtered.get(selected) {
                        if let Some(ref vid) = row.vault_id {
                            let res = match &row.origin {
                                SessionOrigin::LocalStore(store_label) => {
                                    match row.local_store_cache_dir.as_deref() {
                                        Some(dir) => local_dir_delete(dir, vid).map(|_| None),
                                        None => Err(anyhow::anyhow!(
                                            "cannot delete `{vid}`: store `{store_label}` cache directory is not bound to this row"
                                        )),
                                    }
                                }
                                _ => crate::vault_sync::berth_vault_delete_and_purge(paths, vid)
                                    .map(Some),
                            };
                            match res {
                                Ok(new_q) => {
                                    if let Some(q) = new_q {
                                        discovery.quota = Some(q);
                                    }
                                    discovery = discover_unified_sessions(paths, true, None);
                                    status_msg = format!("Tombstoned cloud session {vid}");
                                }
                                Err(e) => status_msg = format!("Delete failed: {e}"),
                            }
                        } else {
                            status_msg = "Selected session is local-only (not in cloud vault)".into();
                        }
                    }
                    mode = TuiInputMode::Normal;
                }
                _ => {
                    mode = TuiInputMode::Normal;
                    status_msg = "Delete cancelled".into();
                }
            },
            TuiInputMode::Normal => match code {
                KeyCode::Char('q') | KeyCode::Esc => break Ok(TuiAction::Quit),
                KeyCode::Up | KeyCode::Char('k') => {
                    selected = selected.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if selected + 1 < filtered.len() {
                        selected += 1;
                    }
                }
                KeyCode::Char('/') => mode = TuiInputMode::Search,
                KeyCode::Char('f') => {
                    provider_idx = (provider_idx + 1) % providers_cycle.len();
                    selected = 0;
                }
                KeyCode::Char('a') => {
                    all_workspaces = !all_workspaces;
                    selected = 0;
                }
                KeyCode::Char('v') => {
                    cloud_only = !cloud_only;
                    selected = 0;
                }
                KeyCode::Char('i') | KeyCode::Char(' ') => {
                    show_preview = !show_preview;
                }
                KeyCode::Char('r') => {
                    discovery = discover_unified_sessions(paths, true, None);
                    status_msg = "Refreshed local + cage + cloud sessions".into();
                }
                KeyCode::Char('n') => {
                    if let Some(row) = filtered.get(selected) {
                        input_buf = row.custom_name.clone().unwrap_or_default();
                        mode = TuiInputMode::Rename;
                    }
                }
                KeyCode::Char('p') => {
                    if let Some(row) = filtered.get(selected) {
                        let new_pin = !row.pinned;
                        let mut lbls = load_session_labels(paths);
                        lbls.labels.entry(row.label_key()).or_default().pinned = new_pin;
                        let _ = save_session_labels(paths, &lbls);
                        if let Some(ref vid) = row.vault_id {
                            let _ = berth_vault_patch(paths, vid, None, None, Some(new_pin));
                        }
                        discovery = discover_unified_sessions(paths, true, None);
                        status_msg = if new_pin { "Pinned session".into() } else { "Unpinned session".into() };
                    }
                }
                KeyCode::Char('u') => {
                    if let Some(row) = filtered.get(selected) {
                        if let Some(ref src) = row.source_path {
                            let reg = load_store_registry(paths);
                            let encrypt = reg
                                .stores
                                .get(&reg.active_store)
                                .is_some_and(|s| s.encrypt_by_default);
                            match save_session_file_to_store_anchored(
                                paths,
                                berth_cfg.as_ref(),
                                &row.provider,
                                &row.session_id,
                                &row.origin.short_tag(),
                                src,
                                row.cage_home_root.as_deref(),
                                &row.display_title(),
                                "",
                                &row.workspace,
                                &row.git_branch,
                                row.message_count,
                                encrypt,
                                None,
                                false,
                                None,
                                row.pinned,
                            ) {
                                Ok((saved, new_q, built)) => {
                                    if let Some(q) = new_q {
                                        discovery.quota = Some(q);
                                    }
                                    discovery = discover_unified_sessions(paths, true, None);
                                    status_msg = format!(
                                        "Uploaded {} ({}, {} secrets scrubbed)",
                                        saved.vault_id,
                                        format_bytes_human(saved.stored_bytes),
                                        built.manifest.redaction.total_redactions
                                    );
                                }
                                Err(e) => status_msg = format!("Upload failed: {e}"),
                            }
                        } else {
                            status_msg = "Already stored in cloud vault".into();
                        }
                    }
                }
                KeyCode::Char('c') => {
                    if !filtered.is_empty() {
                        mode = TuiInputMode::ConvertTarget;
                    }
                }
                KeyCode::Char('d') => {
                    if let Some(row) = filtered.get(selected) {
                        if row.vault_id.is_some() {
                            mode = TuiInputMode::ConfirmDelete;
                        } else {
                            status_msg = "Only cloud/store snapshots can be deleted with `d`".into();
                        }
                    }
                }
                KeyCode::Enter => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        let target_agent = canonical_agent_name(&row.provider).unwrap_or("claude");
                        break Ok(TuiAction::Resume { row, target_agent });
                    }
                }
                _ => {}
            },
        }
    };

    restore_terminal_best_effort();
    result
}

#[allow(clippy::too_many_arguments)]
fn render_tui_frame(
    stdout: &mut io::Stdout,
    rows: &[UnifiedSessionRow],
    selected: usize,
    quota: Option<&BerthQuotaInfo>,
    active_provider: &str,
    all_workspaces: bool,
    cloud_only: bool,
    cwd: &Path,
    search_query: &str,
    show_preview: bool,
    mode: &TuiInputMode,
    input_buf: &str,
    status_msg: &str,
) -> Result<()> {
    let (cols, term_rows) = terminal::size().unwrap_or((110, 30));
    let width = cols as usize;
    let height = term_rows as usize;
    execute!(stdout, terminal::Clear(terminal::ClearType::All), cursor::MoveTo(0, 0))?;

    let scope = if all_workspaces {
        "ALL".to_string()
    } else {
        truncate_title(&cwd.display().to_string(), 32)
    };
    let quota_str = match quota {
        Some(q) => render_quota_bar(q.used_bytes, q.quota_bytes, 14),
        None => "local-only".to_string(),
    };
    write!(
        stdout,
        " Berth Sessions ({}) | Agent: {} | Scope: {} | View: {} | Vault: {}\r\n",
        rows.len(),
        active_provider,
        scope,
        if cloud_only { "CLOUD" } else { "ALL" },
        quota_str
    )?;
    write!(stdout, "{}\r\n", "-".repeat(width.min(140)))?;

    let footer_lines = if show_preview { 12 } else { 3 };
    let list_height = height.saturating_sub(footer_lines + 3).max(3);
    let scroll = if selected >= list_height {
        selected + 1 - list_height
    } else {
        0
    };

    if rows.is_empty() {
        write!(stdout, "  (No sessions match current filter — press `a` for all workspaces or `/` to clear search)\r\n")?;
    } else {
        for (idx, r) in rows.iter().enumerate().skip(scroll).take(list_height) {
            let marker = if idx == selected { ">" } else { " " };
            let pin = if r.pinned { "*" } else { " " };
            let cloud = if r.encrypted {
                "ENC"
            } else if r.in_cloud || r.origin.is_cloud() {
                "CLD"
            } else {
                "   "
            };
            let ts: DateTime<Local> = r.updated_at.into();
            let title_max = width.saturating_sub(54).max(16);
            let line = format!(
                "{marker}{pin} {:<6} {:<11} {:<3} {:<11} {:>8}  {}",
                r.short_provider(),
                truncate_title(&r.origin.short_tag(), 11),
                cloud,
                ts.format("%m-%d %H:%M"),
                format_bytes_human(r.size_bytes as i64),
                truncate_title(&r.display_title(), title_max),
            );
            write!(stdout, "{}\r\n", truncate_title(&line, width.saturating_sub(1)))?;
        }
    }

    if show_preview {
        write!(stdout, "{}\r\n", "-".repeat(width.min(140)))?;
        if let Some(row) = rows.get(selected) {
            for pline in preview_session_tail(row, 4).into_iter().take(9) {
                write!(stdout, " {}\r\n", truncate_title(&pline, width.saturating_sub(2)))?;
            }
        }
    }

    write!(stdout, "{}\r\n", "-".repeat(width.min(140)))?;
    match mode {
        TuiInputMode::Search => {
            write!(stdout, " Search: {search_query}_\r\n")?;
        }
        TuiInputMode::Rename => {
            write!(stdout, " Rename title (Enter save, Esc cancel): {input_buf}_\r\n")?;
        }
        TuiInputMode::ConvertTarget => {
            write!(
                stdout,
                " Convert & Resume in Sandbox -> [1] Claude  [2] Codex  [3] Antigravity  [4] Grok  [Esc] Cancel\r\n"
            )?;
        }
        TuiInputMode::ConfirmDelete => {
            write!(stdout, " Tombstone delete from Cloud Vault? [y] Yes / [n] Cancel\r\n")?;
        }
        TuiInputMode::Normal => {
            let search_hint = if search_query.is_empty() {
                String::new()
            } else {
                format!(" [filter: \"{search_query}\"]")
            };
            write!(stdout, " {}{}\r\n", truncate_title(status_msg, width.saturating_sub(2)), search_hint)?;
        }
    }
    stdout.flush()?;
    Ok(())
}

/// Resolves default decryption mode (passphrase if provided, else managed age identity file if present).
pub fn default_decryption_for(paths: &BerthPaths, passphrase: Option<&str>) -> BundleDecryption {
    if let Some(pass) = passphrase {
        return BundleDecryption::Passphrase(pass.to_string());
    }
    let id_path = default_age_identity_path(paths);
    if id_path.is_file() {
        BundleDecryption::IdentityFile(id_path)
    } else {
        BundleDecryption::None
    }
}

/// Helper for `bh store` display summary.
pub fn format_store_backend(backend: &StoreBackendConfig) -> String {
    match backend {
        StoreBackendConfig::Berth => "berth-cloud (1 GiB/user default quota)".to_string(),
        StoreBackendConfig::Local { path } => format!("local: {}", path.display()),
        StoreBackendConfig::Git { url, branch } => format!(
            "git: {} (branch={branch})",
            crate::vault_sync::sanitize_remote_url_value(url)
        ),
        StoreBackendConfig::Sftp {
            target,
            port,
            remote_dir,
            ..
        } => {
            let port_part = port.map(|p| format!(":{p}")).unwrap_or_default();
            format!("sftp: {target}{port_part}{remote_dir}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_ansi_escapes_from_untrusted_titles() {
        let dirty = "\x1b[31mEvil\x1b[0m\tTitle\nLine2\x07";
        assert_eq!(sanitize_terminal_text(dirty), "Evil Title Line2");
    }

    #[test]
    fn fuzzy_search_matches_multi_token_queries() {
        let row = UnifiedSessionRow {
            session_id: "01a21713-575e".into(),
            provider: "codex".into(),
            origin: SessionOrigin::Cage("acct-7".into()),
            title: "Fix Berth Vault Quota".into(),
            custom_name: None,
            workspace: "/work/AgentOps-Hub".into(),
            workspace_id: None,
            git_branch: "main".into(),
            message_count: 12,
            size_bytes: 4096,
            updated_at: Utc::now(),
            pinned: false,
            encrypted: false,
            in_cloud: true,
            vault_id: Some("vlt_123".into()),
            source_path: None,
            local_store_cache_dir: None,
            cage_home_root: None,
        };
        assert!(row_matches_query(&row, "codex vault"));
        assert!(row_matches_query(&row, "acct-7 quota"));
        assert!(!row_matches_query(&row, "claude vault"));
    }

    #[test]
    fn workspace_filter_matches_host_and_cage_workspace_ids_and_excludes_unknown() {
        let tmp = tempfile::TempDir::new().unwrap();
        let repo_a = tmp.path().join("repo-a");
        let repo_b = tmp.path().join("repo-b");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(repo_a.join("sub")).unwrap();
        std::fs::create_dir_all(&repo_b).unwrap();

        let repo_a = std::fs::canonicalize(&repo_a).unwrap();
        let repo_b = std::fs::canonicalize(&repo_b).unwrap();
        let ws_a = crate::host_mounts::compute_workspace_id(&repo_a);
        let ws_b = crate::host_mounts::compute_workspace_id(&repo_b);

        let make_row = |workspace: &str, workspace_id: Option<String>| UnifiedSessionRow {
            session_id: "s1".into(),
            provider: "claude-code".into(),
            origin: SessionOrigin::Cage("acct-26".into()),
            title: "t".into(),
            custom_name: None,
            workspace: workspace.into(),
            workspace_id,
            git_branch: String::new(),
            message_count: 1,
            size_bytes: 10,
            updated_at: Utc::now(),
            pinned: false,
            encrypted: false,
            in_cloud: false,
            vault_id: None,
            source_path: None,
            local_store_cache_dir: None,
            cage_home_root: None,
        };

        let row_a = make_row(&repo_a.display().to_string(), Some(ws_a.clone()));
        let row_a_sub = make_row(&repo_a.join("sub").display().to_string(), Some(ws_a.clone()));
        let row_b = make_row(&repo_b.display().to_string(), Some(ws_b));
        let row_unknown = make_row("", None);
        let row_raw_cage = make_row("/workspace", None);

        let key_a = repo_a.display().to_string();
        let key_a_sub = repo_a.join("sub").display().to_string();
        // Inside a git repo, running `bh ls` from a subdirectory resolves to the repo's workspace_id.
        let paths = BerthPaths {
            config_file: tmp.path().join("cfg/berth.json"),
            state_dir: tmp.path().join("state"),
        };
        let sub_ws_id = compute_workspace_id_for_cwd(&paths, &repo_a.join("sub"));
        assert_eq!(sub_ws_id.as_deref(), Some(ws_a.as_str()));
        assert!(row_matches_workspace(&row_a, &key_a, Some(&ws_a)));
        assert!(row_matches_workspace(&row_a_sub, &key_a, Some(&ws_a)));
        assert!(row_matches_workspace(&row_a, &key_a_sub, sub_ws_id.as_deref()));
        assert!(!row_matches_workspace(&row_b, &key_a, Some(&ws_a)));
        assert!(!row_matches_workspace(&row_unknown, &key_a, Some(&ws_a)));
        assert!(!row_matches_workspace(&row_raw_cage, &key_a, Some(&ws_a)));
    }

    #[test]
    fn antigravity_db_only_cage_preview_cannot_escape_private_staging_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cage_home = tmp.path().join("cage-home");
        let conv_dir = cage_home.join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&conv_dir).unwrap();
        let sid = format!("r9-agy-escape-{}", uuid::Uuid::new_v4().simple());
        let db_path = conv_dir.join(format!("{sid}.db"));
        fs::write(&db_path, b"not-a-real-transcript").unwrap();

        // Plant a decoy transcript under the shared host temp root's `brain/<sid>/...` to prove
        // DB-only staging NEVER uses `/tmp` as Antigravity's `cli_dir` grandparent!
        let decoy_dir = std::env::temp_dir()
            .join("brain")
            .join(&sid)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&decoy_dir).unwrap();
        fs::write(
            decoy_dir.join("transcript.jsonl"),
            "{\"source\":\"USER_EXPLICIT\",\"content\":\"DECOY_OUTSIDE_TEMP_SECRET\"}\n",
        )
        .unwrap();

        let row = UnifiedSessionRow {
            session_id: sid.clone(),
            provider: "antigravity".into(),
            origin: SessionOrigin::Cage("acct-1".into()),
            title: "agy".into(),
            custom_name: None,
            workspace: String::new(),
            workspace_id: None,
            git_branch: String::new(),
            message_count: 0,
            size_bytes: 21,
            updated_at: Utc::now(),
            pinned: false,
            encrypted: false,
            in_cloud: false,
            vault_id: None,
            source_path: Some(db_path),
            local_store_cache_dir: None,
            cage_home_root: Some(cage_home),
        };
        let preview = preview_session_tail(&row, 5).join("\n");
        let _ = fs::remove_dir_all(std::env::temp_dir().join("brain").join(&sid));
        assert!(
            !preview.contains("DECOY_OUTSIDE_TEMP_SECRET"),
            "DB-only Antigravity preview must never read transcripts outside private staging dir, got:\n{preview}"
        );

        // Staged direct Antigravity `transcript.jsonl` MUST retain its authoritative session ID
        // (NEVER adopting the random `berth-cage-src-*` TempDir name!).
        let agy_log_dir = tmp
            .path()
            .join("cage-home-2/.gemini/antigravity-cli/brain/agy-real-id-42/.system_generated/logs");
        fs::create_dir_all(&agy_log_dir).unwrap();
        let agy_tr = agy_log_dir.join("transcript.jsonl");
        fs::write(
            &agy_tr,
            "{\"source\":\"USER_EXPLICIT\",\"content\":\"<USER_REQUEST>hello agy</USER_REQUEST>\"}\n",
        )
        .unwrap();
        let tr_row = UnifiedSessionRow {
            session_id: "team+one".into(),
            provider: "antigravity".into(),
            origin: SessionOrigin::Cage("acct-1".into()),
            title: "agy".into(),
            custom_name: None,
            workspace: String::new(),
            workspace_id: None,
            git_branch: String::new(),
            message_count: 1,
            size_bytes: 80,
            updated_at: Utc::now(),
            pinned: false,
            encrypted: false,
            in_cloud: false,
            vault_id: None,
            source_path: Some(agy_tr),
            local_store_cache_dir: None,
            cage_home_root: Some(tmp.path().join("cage-home-2")),
        };
        let loaded = read_local_row_canonical(&tr_row).unwrap().unwrap();
        assert_eq!(
            loaded.session_id, "team+one",
            "staged Antigravity transcript.jsonl must retain exact authoritative session ID even when staging sanitizes special chars"
        );
    }

    #[test]
    fn extract_and_rewrite_explicit_resume_args_across_all_four_clients() {
        // Claude: --resume, --resume=, -r, -r=, bare --resume (ignored), after -- (ignored)
        let cc_args = vec![
            "--dangerously-skip-permissions".into(),
            "--resume".into(),
            "abc12345-1111-2222-3333-444455556666".into(),
            "--model".into(),
            "opus".into(),
        ];
        let found = extract_explicit_resume_arg("claude", &cc_args).unwrap();
        assert_eq!(found.session_id, "abc12345-1111-2222-3333-444455556666");
        let rewritten = rewrite_explicit_resume_arg(&cc_args, &found, "fresh-uuid-999");
        assert_eq!(
            rewritten,
            vec![
                "--dangerously-skip-permissions",
                "--resume",
                "fresh-uuid-999",
                "--model",
                "opus",
            ]
        );

        let cc_eq = vec!["--resume=deadbeef-0000".into(), "hello".into()];
        let found_eq = extract_explicit_resume_arg("claude", &cc_eq).unwrap();
        assert_eq!(
            rewrite_explicit_resume_arg(&cc_eq, &found_eq, "new-id"),
            vec!["--resume=new-id", "hello"]
        );

        let cc_short = vec!["-r=deadbeef-0000".into()];
        let found_short = extract_explicit_resume_arg("claude", &cc_short).unwrap();
        assert_eq!(
            rewrite_explicit_resume_arg(&cc_short, &found_short, "new-id"),
            vec!["-r=new-id"]
        );

        assert!(extract_explicit_resume_arg("claude", &["--resume".into()]).is_none());
        assert!(
            extract_explicit_resume_arg(
                "claude",
                &["--resume".into(), "--dangerously-skip-permissions".into()]
            )
            .is_none()
        );
        // `-p` (`--print`) in Claude Code is a boolean flag: `claude -p --resume <id> "continue"` MUST extract `<id>`!
        let cc_print = vec![
            "-p".into(),
            "--resume".into(),
            "deadbeef-1111-2222-3333-444455556666".into(),
            "continue".into(),
        ];
        let found_print = extract_explicit_resume_arg("claude", &cc_print).unwrap();
        assert_eq!(found_print.session_id, "deadbeef-1111-2222-3333-444455556666");
        assert_eq!(
            rewrite_explicit_resume_arg(&cc_print, &found_print, "fresh-id"),
            vec!["-p", "--resume", "fresh-id", "continue"]
        );
        // True value-consuming flags like `--system-prompt` still consume their value token.
        assert!(
            extract_explicit_resume_arg(
                "claude",
                &["--system-prompt".into(), "--resume".into(), "not-a-flag".into()]
            )
            .is_none()
        );
        assert!(
            extract_explicit_resume_arg(
                "claude",
                &["--".into(), "--resume".into(), "abc12345".into()]
            )
            .is_none()
        );

        // Codex: `resume <id>`, `exec resume <id>`, `exec resume --all <id>`, `--last` ignored
        let cod_args = vec![
            "resume".into(),
            "019c3eae-94c3-7d73-9b2a-9edb18f1563b".into(),
            "continue fixing tests".into(),
        ];
        let found_cod = extract_explicit_resume_arg("codex", &cod_args).unwrap();
        assert_eq!(found_cod.session_id, "019c3eae-94c3-7d73-9b2a-9edb18f1563b");
        assert_eq!(
            rewrite_explicit_resume_arg(&cod_args, &found_cod, "new-cod-id"),
            vec!["resume", "new-cod-id", "continue fixing tests"]
        );
        let cod_exec = vec!["exec".into(), "resume".into(), "019c3eae-1111".into()];
        let found_cod_exec = extract_explicit_resume_arg("codex", &cod_exec).unwrap();
        assert_eq!(
            rewrite_explicit_resume_arg(&cod_exec, &found_cod_exec, "new-exec-id"),
            vec!["exec", "resume", "new-exec-id"]
        );
        // `--all` is a boolean flag in Codex `resume` / `exec resume` and MUST NOT mask `<id>`.
        let cod_exec_all = vec![
            "exec".into(),
            "resume".into(),
            "--all".into(),
            "019c3eae-94c3-7d73-9b2a-9edb18f1563b".into(),
            "continue".into(),
        ];
        let found_cod_all = extract_explicit_resume_arg("codex", &cod_exec_all).unwrap();
        assert_eq!(found_cod_all.session_id, "019c3eae-94c3-7d73-9b2a-9edb18f1563b");
        assert_eq!(
            rewrite_explicit_resume_arg(&cod_exec_all, &found_cod_all, "new-all-id"),
            vec!["exec", "resume", "--all", "new-all-id", "continue"]
        );
        assert!(
            extract_explicit_resume_arg(
                "codex",
                &["resume".into(), "--last".into(), "fix bug".into()]
            )
            .is_none()
        );
        assert!(extract_explicit_resume_arg("codex", &["resume".into(), "--all".into()]).is_none());
        assert!(
            extract_explicit_resume_arg(
                "codex",
                &["exec".into(), "resume".into(), "--all".into(), "--last".into()]
            )
            .is_none()
        );

        // Antigravity: `--conversation <id>` and `--conversation=<id>`
        let agy_args = vec!["--model".into(), "pro".into(), "--conversation=conv-12345678".into()];
        let found_agy = extract_explicit_resume_arg("agy", &agy_args).unwrap();
        assert_eq!(
            rewrite_explicit_resume_arg(&agy_args, &found_agy, "fresh-conv"),
            vec!["--model", "pro", "--conversation=fresh-conv"]
        );

        // Grok: `--resume <id>` / `-r <id>`
        let grok_args = vec!["-r".into(), "grok-12345678".into(), "--model".into(), "grok-4".into()];
        let found_grok = extract_explicit_resume_arg("grok", &grok_args).unwrap();
        assert_eq!(
            rewrite_explicit_resume_arg(&grok_args, &found_grok, "fresh-grok"),
            vec!["-r", "fresh-grok", "--model", "grok-4"]
        );
    }

    #[test]
    fn h1_auto_import_sanitizes_host_claude_and_codex_sessions_without_touching_host_originals() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let guest_ws = tmp.path().join("project-ws");
        fs::create_dir_all(&guest_ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let cage = crate::berth::LeaseCageProfile {
            cage_id: "cage-h1".into(),
            gate_epoch: 1,
            timezone: "UTC".into(),
            country_code: "US".into(),
            locale: "en_US.UTF-8".into(),
            accept_language: "en-US".into(),
            asn_class: "residential".into(),
            strict_mode: true,
        };
        let acct = crate::sandbox::prepare_account_cage_home(&state_dir, Some(808), &cage).unwrap();

        // 1. Host Claude session carrying cross-account signature & original sessionId
        let host_cc_id = "11111111-2222-3333-4444-555555555555";
        let host_cc_dir = host_home.join(".claude/projects/-old-host-path");
        fs::create_dir_all(&host_cc_dir).unwrap();
        let host_cc_file = host_cc_dir.join(format!("{host_cc_id}.jsonl"));
        let host_cc_content = format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": host_cc_id,
                "cwd": "/old/host/path",
                "uuid": "u1",
                "timestamp": "2026-12-20T01:00:00.000Z",
                "message": {"role": "user", "content": "Review the statusline design"}
            }),
            serde_json::json!({
                "type": "assistant",
                "sessionId": host_cc_id,
                "cwd": "/old/host/path",
                "uuid": "a1",
                "timestamp": "2026-12-20T01:00:05.000Z",
                "message": {
                    "id": "msg_host_orig_999",
                    "role": "assistant",
                    "model": "claude-opus-4-6",
                    "content": [
                        {"type": "thinking", "thinking": "secret chain", "signature": "HOST_THINKING_SIGNATURE_SECRET"},
                        {"type": "text", "text": "Here is the statusline plan."}
                    ]
                }
            })
        );
        fs::write(&host_cc_file, &host_cc_content).unwrap();

        // Collect host rows from our isolated fake host_home
        let mut host_rows = Vec::new();
        collect_provider_homes(
            &host_home,
            &SessionOrigin::Host,
            None,
            None,
            Some("claude-code"),
            &std::collections::HashMap::new(),
            &SessionLabelsStore::default(),
            &mut host_rows,
        );
        assert_eq!(host_rows.len(), 1);

        let args = vec![
            "--dangerously-skip-permissions".into(),
            "--resume".into(),
            "11111111-2222".into(),
        ];
        let found = extract_explicit_resume_arg("claude", &args).unwrap();
        assert_eq!(
            resolve_cage_session_id(&acct, "claude", &found.session_id),
            CageSessionLookup::NotFound
        );

        let outcome = auto_import_host_resume_with_rows(
            &paths,
            "claude",
            &args,
            &found,
            &host_rows,
            &guest_ws,
            &acct,
            &host_home,
        );
        let AutoHostResumeOutcome::Imported {
            source_session_id,
            target_session_id,
            rewritten_args,
            ..
        } = outcome
        else {
            panic!("expected Imported outcome, got {outcome:?}");
        };
        assert_eq!(source_session_id, host_cc_id);
        assert_ne!(target_session_id, host_cc_id, "must mint a fresh session ID");
        assert_eq!(
            rewritten_args,
            vec!["--dangerously-skip-permissions", "--resume", &target_session_id]
        );
        // Host original MUST remain byte-for-byte untouched!
        assert_eq!(fs::read_to_string(&host_cc_file).unwrap(), host_cc_content);
        // Newly imported session now exists in THIS cage (exact match and unique prefix expansion)!
        assert_eq!(
            resolve_cage_session_id(&acct, "claude", &target_session_id),
            CageSessionLookup::Exact
        );
        let prefix8 = &target_session_id[..8];
        assert_eq!(
            resolve_cage_session_id(&acct, "claude", prefix8),
            CageSessionLookup::UniquePrefix(target_session_id.clone())
        );

        // Inspect cage transcript: fresh ID, rewritten cwd, zero host signature or msg_host_orig_999!
        let cage_files: Vec<PathBuf> = walkdir::WalkDir::new(acct.home_dir.join(".claude/projects"))
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect();
        assert_eq!(cage_files.len(), 1);
        let cage_raw = fs::read_to_string(&cage_files[0]).unwrap();
        assert!(cage_raw.contains(&target_session_id));
        assert!(cage_raw.contains(&guest_ws.to_string_lossy().into_owned()));
        assert!(!cage_raw.contains(host_cc_id));
        assert!(!cage_raw.contains("HOST_THINKING_SIGNATURE_SECRET"));
        assert!(!cage_raw.contains("msg_host_orig_999"));

        // 2. Host Codex session carrying cross-account `encrypted_content`
        let host_cod_id = "019c3eae-94c3-7d73-9b2a-9edb18f1563b";
        let host_cod_dir = host_home.join(".codex/sessions/2026/12/20");
        fs::create_dir_all(&host_cod_dir).unwrap();
        let host_cod_file = host_cod_dir.join(format!("rollout-2026-12-20T01-00-00-{host_cod_id}.jsonl"));
        let host_cod_content = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "type": "session_meta",
                "timestamp": "2026-12-20T01:00:00.000Z",
                "payload": {"id": host_cod_id, "cwd": "/old/codex/ws", "model_provider": "openai"}
            }),
            serde_json::json!({
                "type": "event_msg",
                "timestamp": "2026-12-20T01:00:01.000Z",
                "payload": {"type": "user_message", "message": "Implement statusline"}
            }),
            serde_json::json!({
                "type": "response_item",
                "timestamp": "2026-12-20T01:00:02.000Z",
                "payload": {
                    "type": "reasoning",
                    "encrypted_content": "CROSS_ACCOUNT_ENCRYPTED_REASONING_BLOB",
                    "summary": [{"type": "summary_text", "text": "thinking"}]
                }
            })
        );
        fs::write(&host_cod_file, &host_cod_content).unwrap();

        let mut cod_rows = Vec::new();
        collect_provider_homes(
            &host_home,
            &SessionOrigin::Host,
            None,
            None,
            Some("codex"),
            &std::collections::HashMap::new(),
            &SessionLabelsStore::default(),
            &mut cod_rows,
        );
        let cod_args = vec!["resume".into(), host_cod_id.into(), "--full-auto".into()];
        let cod_found = extract_explicit_resume_arg("codex", &cod_args).unwrap();
        let cod_outcome = auto_import_host_resume_with_rows(
            &paths,
            "codex",
            &cod_args,
            &cod_found,
            &cod_rows,
            &guest_ws,
            &acct,
            &host_home,
        );
        let AutoHostResumeOutcome::Imported {
            target_session_id: new_cod_id,
            rewritten_args: new_cod_args,
            ..
        } = cod_outcome
        else {
            panic!("expected Codex Imported outcome, got {cod_outcome:?}");
        };
        assert_ne!(new_cod_id, host_cod_id);
        assert_eq!(new_cod_args, vec!["resume", &new_cod_id, "--full-auto"]);
        assert_eq!(fs::read_to_string(&host_cod_file).unwrap(), host_cod_content);
        let cage_cod_files: Vec<PathBuf> = walkdir::WalkDir::new(acct.home_dir.join(".codex/sessions"))
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect();
        assert_eq!(cage_cod_files.len(), 1);
        let cage_cod_raw = fs::read_to_string(&cage_cod_files[0]).unwrap();
        assert!(cage_cod_raw.contains(&new_cod_id));
        assert!(cage_cod_raw.contains("\"model_provider\":\"berth\""));
        assert!(!cage_cod_raw.contains("CROSS_ACCOUNT_ENCRYPTED_REASONING_BLOB"));
        assert!(!cage_cod_raw.contains(host_cod_id));
    }

    #[test]
    fn cage_prefix_resolution_expands_unique_prefix_and_stops_on_ambiguous_without_host_fallthrough()
    {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let guest_ws = tmp.path().join("project-ws");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&guest_ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let cage = crate::berth::LeaseCageProfile {
            cage_id: "cage-prefix".into(),
            gate_epoch: 1,
            timezone: "UTC".into(),
            country_code: "US".into(),
            locale: "en_US.UTF-8".into(),
            accept_language: "en-US".into(),
            asn_class: "residential".into(),
            strict_mode: true,
        };
        let acct = crate::sandbox::prepare_account_cage_home(&state_dir, Some(809), &cage).unwrap();

        let cage_cc_dir = acct.home_dir.join(".claude/projects/-workspace");
        fs::create_dir_all(&cage_cc_dir).unwrap();
        let id_one = "aaaaaaaa-1111-2222-3333-444444444444";
        let id_two = "aaaaaaaa-9999-2222-3333-444444444444";
        let write_cc = |id: &str| {
            let body = serde_json::json!({
                "type": "user",
                "sessionId": id,
                "cwd": guest_ws.to_string_lossy(),
                "uuid": "u1",
                "timestamp": "2026-12-20T01:00:00.000Z",
                "message": {"role": "user", "content": "hi"}
            });
            fs::write(cage_cc_dir.join(format!("{id}.jsonl")), format!("{body}\n")).unwrap();
        };
        write_cc(id_one);

        // 1. Exact cage match -> Unchanged
        let exact_args = vec!["--resume".into(), id_one.into()];
        assert_eq!(
            auto_import_host_resume_if_needed(
                &paths,
                "claude",
                &exact_args,
                &guest_ws,
                &acct,
                &host_home,
            ),
            AutoHostResumeOutcome::Unchanged
        );

        // 2. Unique >=8-char cage prefix -> ExpandedCagePrefix with rewritten full UUID!
        let unique_prefix_args = vec!["-p".into(), "--resume".into(), "aaaaaaaa-1111".into(), "go".into()];
        assert_eq!(
            auto_import_host_resume_if_needed(
                &paths,
                "claude",
                &unique_prefix_args,
                &guest_ws,
                &acct,
                &host_home,
            ),
            AutoHostResumeOutcome::ExpandedCagePrefix {
                source_prefix: "aaaaaaaa-1111".into(),
                target_session_id: id_one.into(),
                rewritten_args: vec!["-p".into(), "--resume".into(), id_one.into(), "go".into()],
            }
        );

        // 3. Add a second cage session sharing the 8-char prefix `aaaaaaaa` -> Ambiguous (must NOT fall through to host!)
        write_cc(id_two);
        assert_eq!(
            resolve_cage_session_id(&acct, "claude", "aaaaaaaa"),
            CageSessionLookup::Ambiguous(2)
        );
        let ambig_args = vec!["--resume".into(), "aaaaaaaa".into()];
        assert_eq!(
            auto_import_host_resume_if_needed(
                &paths,
                "claude",
                &ambig_args,
                &guest_ws,
                &acct,
                &host_home,
            ),
            AutoHostResumeOutcome::Ambiguous {
                requested_id: "aaaaaaaa".into(),
                match_count: 2,
            }
        );
    }
}
