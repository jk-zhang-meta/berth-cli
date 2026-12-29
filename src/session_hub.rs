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
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local, Utc};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::terminal::{self, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{cursor, execute};
use serde::{Deserialize, Serialize};

use crate::berth::{BerthConfig, BerthPaths, load_config, write_private_file_atomic};
use crate::bundle::{BundleDecryption, UnpackedBundle};
use crate::cage_fs::AccountCageHome;
use crate::discovery::ProviderRegistry;
use crate::model::{CanonicalMessage, CanonicalSession, MessageRole, truncate_title};
use crate::providers::claude_code::{ClaudeCode, project_dir_key};
use crate::providers::codex::Codex;
use crate::providers::grok::Grok;
use crate::providers::{Provider, WriteOptions};
use crate::vault_sync::{
    BerthQuotaInfo, StoreBackendConfig, VaultRecordSummary, berth_vault_download,
    berth_vault_patch, default_age_identity_path, format_bytes_human, load_store_registry,
    local_dir_delete, local_dir_get_bundle, local_dir_load_index, render_quota_bar,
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
        format!(
            "{}:{}:{}",
            self.origin.short_tag(),
            self.provider,
            self.session_id
        )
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
    resolved
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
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
                    rows.push(row_from_vault_summary(
                        &item,
                        SessionOrigin::CloudVault(item.vault_id.clone()),
                    ));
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
            let mirror_root = cage_dir.join("sessions-mirror");
            if is_real_dir_no_symlink(&mirror_root) {
                collect_mirrored_cage_sessions(
                    &mirror_root,
                    &SessionOrigin::Cage(format!("{acct_key}/vm-mirror")),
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

    // Deduplicate Cage / vm-mirror entries ONLY for `HostAuthoritativePhantom`
    // providers (`claude`, `codex`, `grok`) when an authoritative Host session
    // with the exact same `(canonical_provider, session_id)` exists.
    // `GuestAuthoritativeMirror` providers (such as `agy`) retain their VM mirror
    // rows even if a host copy exists with the same ID!
    let adapter_registry = crate::agent_adapter::AgentRegistry::builtin();
    let is_host_authoritative_provider = |provider: &str| -> bool {
        canonical_agent_name(provider)
            .ok()
            .and_then(|canon| adapter_registry.resolve(canon))
            .is_some_and(|a| {
                a.session_store().persistence
                    == crate::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom
            })
    };
    let host_keys: std::collections::HashSet<(String, String)> = rows
        .iter()
        .filter(|r| {
            matches!(r.origin, SessionOrigin::Host) && is_host_authoritative_provider(&r.provider)
        })
        .map(|r| {
            let p = canonical_agent_name(&r.provider)
                .map(str::to_string)
                .unwrap_or_else(|_| r.provider.clone());
            (p, r.session_id.clone())
        })
        .collect();
    if !host_keys.is_empty() {
        rows.retain(|r| {
            if !matches!(r.origin, SessionOrigin::Cage(_))
                || !is_host_authoritative_provider(&r.provider)
            {
                return true;
            }
            let p = canonical_agent_name(&r.provider)
                .map(str::to_string)
                .unwrap_or_else(|_| r.provider.clone());
            !host_keys.contains(&(p, r.session_id.clone()))
        });
    }

    // 4. Include local vault cache records across all registered store caches.
    let mut existing_vids: std::collections::HashSet<String> =
        rows.iter().filter_map(|r| r.vault_id.clone()).collect();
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
                    let mut row =
                        row_from_vault_summary(rec, SessionOrigin::LocalStore(store_label.clone()));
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
        return Path::new(host_root)
            .join(rel)
            .to_string_lossy()
            .into_owned();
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
        let claude_dir = if is_cage {
            home_root.join(".claude")
        } else {
            crate::vm::host_session_store::resolve_native_provider_home("claude", home_root)
        };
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
        let codex_dir = if is_cage {
            home_root.join(".codex")
        } else {
            crate::vm::host_session_store::resolve_native_provider_home("codex", home_root)
        };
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
        let grok_dir = if is_cage {
            home_root.join(".grok")
        } else {
            crate::vm::host_session_store::resolve_native_provider_home("grok", home_root)
        };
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

/// Discovers read-only Micro-VM mirrored sessions under
/// `<state_dir>/cages/<acct>/sessions-mirror/{claude,codex,agy,grok}/`
/// WITHOUT booting the Micro-VM, refusing symlinks at every level.
fn collect_mirrored_cage_sessions(
    mirror_root: &Path,
    origin: &SessionOrigin,
    provider_filter: Option<&str>,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    out: &mut Vec<UnifiedSessionRow>,
) {
    if !is_real_dir_no_symlink(mirror_root) {
        return;
    }
    let start_len = out.len();
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();

    // 1. Claude Code (`sessions-mirror/claude/` or `sessions-mirror/claude-code/`)
    if provider_filter.is_none_or(|f| matches_provider_filter("claude-code", f)) {
        for sub in ["claude", "claude-code"] {
            let dir = mirror_root.join(sub);
            if is_real_dir_no_symlink(&dir) {
                collect_mirrored_claude_dir(
                    &dir,
                    mirror_root,
                    origin,
                    cloud_ids,
                    labels,
                    &mut seen,
                    out,
                );
            }
        }
    }

    // 2. Codex (`sessions-mirror/codex/`)
    if provider_filter.is_none_or(|f| matches_provider_filter("codex", f)) {
        let dir = mirror_root.join("codex");
        if is_real_dir_no_symlink(&dir) {
            collect_mirrored_codex_dir(
                &dir,
                mirror_root,
                origin,
                cloud_ids,
                labels,
                &mut seen,
                out,
            );
        }
    }

    // 3. Grok (`sessions-mirror/grok/`)
    if provider_filter.is_none_or(|f| matches_provider_filter("grok", f)) {
        let dir = mirror_root.join("grok");
        if is_real_dir_no_symlink(&dir) {
            let mut grok_rows = Vec::new();
            for nested_sessions in [dir.join(".grok").join("sessions"), dir.join("sessions")] {
                if is_real_dir_no_symlink(&nested_sessions) {
                    collect_grok_sessions(
                        &nested_sessions,
                        origin,
                        Some(mirror_root),
                        cloud_ids,
                        labels,
                        &mut grok_rows,
                    );
                }
            }
            // Direct `<group>/<session-id>/updates.jsonl` mirrored from `.grok/sessions`.
            collect_grok_sessions(
                &dir,
                origin,
                Some(mirror_root),
                cloud_ids,
                labels,
                &mut grok_rows,
            );
            for row in grok_rows {
                if seen.insert((row.provider.clone(), row.session_id.clone())) {
                    out.push(row);
                }
            }
        }
    }

    // 4. Antigravity (`sessions-mirror/agy/` or `sessions-mirror/antigravity/`)
    if provider_filter.is_none_or(|f| matches_provider_filter("antigravity", f)) {
        for sub in ["agy", "antigravity"] {
            let dir = mirror_root.join(sub);
            if is_real_dir_no_symlink(&dir) {
                let mut agy_rows = Vec::new();
                collect_agy_sessions(
                    &dir,
                    origin,
                    Some(mirror_root),
                    cloud_ids,
                    labels,
                    &mut agy_rows,
                );
                for nested in [
                    dir.join(".gemini").join("antigravity-cli"),
                    dir.join("antigravity-cli"),
                ] {
                    if is_real_dir_no_symlink(&nested) {
                        collect_agy_sessions(
                            &nested,
                            origin,
                            Some(mirror_root),
                            cloud_ids,
                            labels,
                            &mut agy_rows,
                        );
                    }
                }
                for row in agy_rows {
                    if seen.insert((row.provider.clone(), row.session_id.clone())) {
                        out.push(row);
                    }
                }
            }
        }
    }

    // Pin `cage_home_root` to `mirror_root` so `load_canonical_session` verifies containment safely.
    for row in &mut out[start_len..] {
        row.cage_home_root = Some(mirror_root.to_path_buf());
    }
}

fn collect_mirrored_claude_dir(
    claude_mirror_dir: &Path,
    mirror_anchor: &Path,
    origin: &SessionOrigin,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    seen: &mut std::collections::HashSet<(String, String)>,
    out: &mut Vec<UnifiedSessionRow>,
) {
    // Support `<claude_dir>/.claude/projects/<proj>/<sid>.jsonl` (emitted by
    // `berth-guestd` SessionSync), `<claude_dir>/projects/<proj>/<sid>.jsonl`,
    // AND `<claude_dir>/<proj>/<sid>.jsonl`.
    let mut scan_roots = Vec::new();
    for nested in [
        claude_mirror_dir.join(".claude").join("projects"),
        claude_mirror_dir.join("projects"),
    ] {
        if is_real_dir_no_symlink(&nested) {
            scan_roots.push(nested);
        }
    }
    scan_roots.push(claude_mirror_dir.to_path_buf());

    for root in scan_roots {
        let Ok(read_dir) = fs::read_dir(&root) else {
            continue;
        };
        let mut entries: Vec<fs::DirEntry> = read_dir.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            if meta.is_file() {
                maybe_push_mirrored_claude_file(
                    &path,
                    mirror_anchor,
                    origin,
                    cloud_ids,
                    labels,
                    seen,
                    out,
                );
            } else if meta.is_dir() {
                // Skip `projects` when scanning `claude_mirror_dir` directly since it was already scanned.
                if root == claude_mirror_dir && name == "projects" {
                    continue;
                }
                let Ok(sub_read_dir) = fs::read_dir(&path) else {
                    continue;
                };
                let mut sub_entries: Vec<fs::DirEntry> = sub_read_dir.flatten().collect();
                sub_entries.sort_by_key(|e| e.file_name());
                for sub in sub_entries {
                    let sp = sub.path();
                    if fs::symlink_metadata(&sp)
                        .map(|m| !m.file_type().is_symlink() && m.is_file())
                        .unwrap_or(false)
                    {
                        maybe_push_mirrored_claude_file(
                            &sp,
                            mirror_anchor,
                            origin,
                            cloud_ids,
                            labels,
                            seen,
                            out,
                        );
                    }
                }
            }
        }
    }
}

fn maybe_push_mirrored_claude_file(
    path: &Path,
    mirror_anchor: &Path,
    origin: &SessionOrigin,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    seen: &mut std::collections::HashSet<(String, String)>,
    out: &mut Vec<UnifiedSessionRow>,
) {
    if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
        return;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return;
    };
    let Ok(file) = crate::cage_fs::open_regular_file_under_anchor(mirror_anchor, path) else {
        return;
    };
    let mut sid = None;
    let mut saw_valid_json_obj = false;
    for line in BufReader::new(file).lines().map_while(Result::ok).take(32) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed)
            && v.is_object()
        {
            saw_valid_json_obj = true;
            if let Some(s) = v.get("sessionId").and_then(|x| x.as_str())
                && !s.trim().is_empty()
            {
                sid = Some(s.to_string());
                break;
            }
        }
    }
    if !saw_valid_json_obj {
        return;
    }
    let session_id = sid.unwrap_or_else(|| stem.to_string());
    let key = ("claude-code".to_string(), session_id.clone());
    if session_id.trim().is_empty() || seen.contains(&key) {
        return;
    }
    if let Some(mut row) =
        quick_inspect_claude_jsonl(&session_id, path, origin.clone(), Some(mirror_anchor))
    {
        apply_cloud_and_labels(&mut row, cloud_ids, labels);
        if seen.insert(key) {
            out.push(row);
        }
    }
}

fn collect_mirrored_codex_dir(
    codex_mirror_dir: &Path,
    mirror_anchor: &Path,
    origin: &SessionOrigin,
    cloud_ids: &std::collections::HashMap<(String, String), String>,
    labels: &SessionLabelsStore,
    seen: &mut std::collections::HashSet<(String, String)>,
    out: &mut Vec<UnifiedSessionRow>,
) {
    // Support `<codex_dir>/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` (emitted by
    // `berth-guestd` SessionSync), `<codex_dir>/sessions/YYYY/MM/DD/rollout-*.jsonl`,
    // AND `<codex_dir>/YYYY/MM/DD/rollout-*.jsonl`.
    for entry in walkdir::WalkDir::new(codex_mirror_dir)
        .follow_links(false)
        .sort_by_file_name()
        .max_depth(7)
        .into_iter()
        .flatten()
    {
        if entry.path_is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || !fname.ends_with(".jsonl") {
            continue;
        }
        let Ok(file) = crate::cage_fs::open_regular_file_under_anchor(mirror_anchor, path) else {
            continue;
        };
        let fallback_sid = fname.strip_suffix(".jsonl").unwrap_or(fname).to_string();
        let mut session_id = String::new();
        let mut is_subagent = false;
        let mut saw_valid_json_obj = false;
        for line in BufReader::new(file).lines().map_while(Result::ok).take(28) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            if !v.is_object() {
                continue;
            }
            saw_valid_json_obj = true;
            if v.get("type").and_then(|x| x.as_str()) == Some("session_meta")
                && let Some(p) = v.get("payload")
            {
                if p.pointer("/source/subagent").is_some() {
                    is_subagent = true;
                    break;
                }
                if let Some(id) = p.get("id").and_then(|x| x.as_str())
                    && !id.trim().is_empty()
                {
                    session_id = id.to_string();
                    break;
                }
            }
        }
        if is_subagent || !saw_valid_json_obj {
            continue;
        }
        if session_id.is_empty() {
            session_id = fallback_sid;
        }
        let key = ("codex".to_string(), session_id.clone());
        if session_id.trim().is_empty() || seen.contains(&key) {
            continue;
        }
        if let Some(mut row) = quick_inspect_codex_rollout(
            &session_id,
            path,
            origin.clone(),
            None,
            Some(mirror_anchor),
        ) {
            apply_cloud_and_labels(&mut row, cloud_ids, labels);
            if seen.insert(key) {
                out.push(row);
            }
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
        format!(
            "[encrypted] {}",
            item.vault_id.chars().take(14).collect::<String>()
        )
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
        crate::cage_fs::open_regular_file_under_anchor(anchor, path).ok()?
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
            Some("system") if v.get("subtype").and_then(|x| x.as_str()) == Some("away_summary") => {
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
        .unwrap_or_else(|| format!("claude/{}", session_id.chars().take(12).collect::<String>()));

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
        crate::cage_fs::open_regular_file_under_anchor(anchor, path).ok()?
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
                                if let Some(txt) = extract_quick_text(v.pointer("/payload/content"))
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
        title = format!("codex/{}", session_id.chars().take(12).collect::<String>());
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

fn inspect_grok_session_dir(
    group_dir: &Path,
    sdir: &Path,
    origin: &SessionOrigin,
    cage_anchor: Option<&Path>,
    skip_empty_updates: bool,
) -> Option<UnifiedSessionRow> {
    if fs::symlink_metadata(sdir)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return None;
    }
    let updates = sdir.join("updates.jsonl");
    let meta = if let Some(anchor) = cage_anchor {
        crate::cage_fs::open_regular_file_under_anchor(anchor, &updates)
            .and_then(|f| Ok(f.metadata()?))
            .ok()?
    } else {
        match fs::symlink_metadata(&updates) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
            _ => return None,
        }
    };
    if skip_empty_updates && meta.len() == 0 {
        return None;
    }
    let sid = sdir.file_name().and_then(|n| n.to_str())?;
    if sid.is_empty() {
        return None;
    }
    let mut title = format!("grok/{}", sid.chars().take(12).collect::<String>());
    let mut workspace = String::new();
    let mut msg_count = 0usize;
    let summary_path = sdir.join("summary.json");
    let summary_raw = if let Some(anchor) = cage_anchor {
        crate::cage_fs::read_optional_regular_file_under_anchor(anchor, &summary_path, 512 * 1024)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
    } else {
        match fs::symlink_metadata(&summary_path) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                fs::read_to_string(&summary_path).ok()
            }
            _ => None,
        }
    };
    if let Some(raw) = summary_raw
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(t) = v
            .get("generated_title")
            .or_else(|| v.get("session_summary"))
            .or_else(|| v.get("title"))
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            title = t.to_string();
        }
        if let Some(c) = v
            .pointer("/info/cwd")
            .or_else(|| v.get("cwd"))
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            workspace = c.to_string();
        }
        if let Some(n) = v
            .get("num_chat_messages")
            .or_else(|| v.get("num_messages"))
            .or_else(|| v.get("message_count"))
            .and_then(|x| x.as_u64())
        {
            msg_count = n as usize;
        }
    }
    if workspace.is_empty() {
        let cwd_marker = group_dir.join(".cwd");
        let marker_text = if let Some(anchor) = cage_anchor {
            crate::cage_fs::read_optional_regular_file_under_anchor(anchor, &cwd_marker, 64 * 1024)
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
        } else {
            match fs::symlink_metadata(&cwd_marker) {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                    fs::read_to_string(&cwd_marker).ok()
                }
                _ => None,
            }
        };
        if let Some(trimmed) = marker_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            workspace = trimmed.to_string();
        } else if let Some(name) = group_dir.file_name().and_then(|n| n.to_str())
            && let Ok(decoded) = urlencoding::decode(name)
            && !decoded.trim().is_empty()
        {
            workspace = decoded.into_owned();
        }
    }
    Some(UnifiedSessionRow {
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
        let group_path = grp.path();
        if fs::symlink_metadata(&group_path)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            continue;
        }
        let Ok(sessions) = fs::read_dir(&group_path) else {
            continue;
        };
        for sess in sessions.flatten() {
            if let Some(mut row) =
                inspect_grok_session_dir(&group_path, &sess.path(), origin, cage_anchor, false)
            {
                apply_cloud_and_labels(&mut row, cloud_ids, labels);
                out.push(row);
            }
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
                    match crate::cage_fs::open_regular_file_under_anchor(anchor, &transcript) {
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
                let mut title = format!("agy/{}", sid.chars().take(12).collect::<String>());
                let mut workspace = String::new();
                if let Ok((head, _)) = read_head_and_tail_lines_from_file(file, 12, 0) {
                    for line in head {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                            if workspace.is_empty()
                                && let Some(ws) = v
                                    .get("cwd")
                                    .or_else(|| v.get("workspace"))
                                    .and_then(|x| x.as_str())
                                    .filter(|s| !s.trim().is_empty())
                            {
                                workspace = ws.to_string();
                            }
                            if v.get("source").and_then(|x| x.as_str()) == Some("USER_EXPLICIT")
                                && let Some(c) = v.get("content").and_then(|x| x.as_str())
                            {
                                let stripped = c
                                    .replace("<USER_REQUEST>", "")
                                    .replace("</USER_REQUEST>", "");
                                let trimmed = stripped.trim();
                                if !trimmed.is_empty() {
                                    title = truncate_title(trimmed, 90);
                                    if !workspace.is_empty() {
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
                    workspace,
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
                    match crate::cage_fs::open_regular_file_under_anchor(anchor, &db_path)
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
                let Some(sid) = db_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(ToOwned::to_owned)
                else {
                    continue;
                };
                if sid.is_empty() || seen_ids.contains(&sid) {
                    continue;
                }
                let mut row = UnifiedSessionRow {
                    session_id: sid.clone(),
                    provider: "antigravity".to_string(),
                    origin: origin.clone(),
                    title: format!("agy/{}", sid.chars().take(12).collect::<String>()),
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
        other => {
            bail!("unsupported launch target `{other}` (expected claude, codex, agy, or grok)")
        }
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

pub fn native_resume_args_for(agent: &str, sid: &str) -> Vec<String> {
    match agent {
        "claude" => vec!["--resume".to_string(), sid.to_string()],
        "codex" => vec!["resume".to_string(), sid.to_string()],
        "agy" => vec!["--conversation".to_string(), sid.to_string()],
        "grok" => vec!["--resume".to_string(), sid.to_string()],
        _ => vec![],
    }
}

fn write_canonical_into_cage(
    canonical: &CanonicalSession,
    target_agent: &'static str,
    target_workspace: &Path,
    target_cage_home: &AccountCageHome,
) -> Result<PreparedResume> {
    let opts = WriteOptions { force: false };
    let written = match target_agent {
        "claude" => {
            ClaudeCode.write_session_to_cage_home(&target_cage_home.home_dir, canonical, &opts)?
        }
        "codex" => Codex.write_session_to_cage_home_with_provider(
            &target_cage_home.home_dir,
            canonical,
            "berth",
        )?,
        "agy" => crate::providers::antigravity::Antigravity.write_session_to_cage_home(
            &target_cage_home.home_dir,
            canonical,
            &opts,
        )?,
        "grok" => Grok.write_session_to_cage_home(&target_cage_home.home_dir, canonical, &opts)?,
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
    // Same-agent resume of a session ALREADY residing in THIS exact target cage home:
    // verify non-symlink containment via kernel-pinned `open_regular_file_under_anchor` first!
    if let Some(ref src) = row.source_path {
        if src.starts_with(&target_cage_home.home_dir)
            && canonical_agent_name(&row.provider).ok() == Some(target_agent)
            && crate::cage_fs::open_regular_file_under_anchor(&target_cage_home.home_dir, src)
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

    write_canonical_into_cage(&canonical, target_agent, target_workspace, target_cage_home)
}

/// Materializes (or directly reuses) a unified session in native host storage
/// (`real_home`) anchored at `target_workspace` for host-authoritative agents
/// (`claude`, `codex`, `grok`).
///
/// - Same-provider Host sessions already residing in `target_workspace` are
///   reused zero-copy under their exact native `session_id`.
/// - Cross-provider conversions (`--to codex`/`claude`/`grok`), Cloud Vault /
///   Local Store restores, legacy Cage sessions, or Host sessions moving into a
///   different workspace are written directly into native host storage so both
///   Berth's ephemeral VM phantom and local native CLIs can resume them.
pub fn materialize_session_into_host(
    paths: &BerthPaths,
    row: &UnifiedSessionRow,
    target_agent: &'static str,
    target_workspace: &Path,
    real_home: &Path,
    decryption: &BundleDecryption,
) -> Result<PreparedResume> {
    let target_canon =
        fs::canonicalize(target_workspace).unwrap_or_else(|_| target_workspace.to_path_buf());

    if matches!(row.origin, SessionOrigin::Host)
        && canonical_agent_name(&row.provider).ok() == Some(target_agent)
        && let Some(ref src) = row.source_path
        && src.is_file()
    {
        let same_ws = !row.workspace.trim().is_empty() && {
            let row_ws =
                fs::canonicalize(&row.workspace).unwrap_or_else(|_| PathBuf::from(&row.workspace));
            row_ws == target_canon
        };
        if same_ws {
            return Ok(PreparedResume {
                target_agent,
                target_session_id: row.session_id.clone(),
                native_resume_args: native_resume_args_for(target_agent, &row.session_id),
                target_workspace: target_canon,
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
    canonical.workspace = Some(target_canon.clone());

    let opts = WriteOptions { force: false };
    let written = match target_agent {
        "claude" => {
            let claude_home =
                crate::vm::host_session_store::resolve_native_provider_home("claude", real_home);
            ClaudeCode.write_session_to_home(&claude_home, &canonical, &opts)?
        }
        "codex" => {
            let codex_home =
                crate::vm::host_session_store::resolve_native_provider_home("codex", real_home);
            let host_provider =
                crate::vm::host_session_store::detect_host_codex_model_provider_in_codex_home(
                    &codex_home,
                );
            let w = Codex.write_session_to_home_with_provider(
                &codex_home,
                &codex_home,
                &canonical,
                &opts,
                &host_provider,
            )?;
            if let Some(rollout) = w.paths.first() {
                let _ = crate::providers::codex::register_host_thread_if_missing_in_codex_home(
                    &codex_home,
                    &w.session_id,
                    rollout,
                    &target_canon,
                );
            }
            w
        }
        "grok" => {
            let grok_home =
                crate::vm::host_session_store::resolve_native_provider_home("grok", real_home);
            Grok.write_session_to_home(&grok_home, &canonical, &opts)?
        }
        other => {
            bail!(
                "host-authoritative session materialization is not supported for target agent `{other}`"
            );
        }
    };

    Ok(PreparedResume {
        target_agent,
        target_session_id: written.session_id.clone(),
        native_resume_args: native_resume_args_for(target_agent, &written.session_id),
        target_workspace: target_canon,
        written_paths: written.paths,
        warnings: written.warnings,
    })
}

// ---------------------------------------------------------------------------
// Automatic Sanitized Workspace Host-Session Sync (v7.3.0)
// ---------------------------------------------------------------------------

pub const HOST_SESSION_SYNC_LEDGER_FILE: &str = ".berth-host-session-sync.json";
pub const HOST_SESSION_SYNC_LOCK_FILE: &str = ".host-session-sync.lock";
pub const DEFAULT_HOST_SESSION_SYNC_LIMIT: usize = 30;
const MIN_HOST_SESSION_SYNC_LIMIT: usize = 1;
const MAX_HOST_SESSION_SYNC_LIMIT: usize = 100;
const CODEX_HOST_SCAN_CAP: usize = 600;
const HOST_SESSION_SYNC_LEDGER_VERSION: u32 = 1;
pub const HOST_SESSION_SYNC_SANITIZER_REV: u32 = 2;
/// Safety margin below `SystemTime::now()` so untouched auto-imported host sessions stay
/// strictly older than `rebind_continue`'s `launch_started_at` tolerance window (up to 4s).
const HOST_SYNC_MTIME_SAFETY_MARGIN: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedFileStat {
    pub rel_path: String,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedHostSessionEntry {
    pub agent: String,
    #[serde(default)]
    pub target_workspace: String,
    pub host_session_id: String,
    pub host_source_path: String,
    pub host_mtime_secs: i64,
    pub host_mtime_nanos: u32,
    pub host_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_aux_mtime_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_aux_mtime_nanos: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_aux_size: Option<u64>,
    pub cage_session_id: String,
    pub cage_rel_paths: Vec<String>,
    pub cage_written_stats: Vec<TrackedFileStat>,
    #[serde(default)]
    pub diverged: bool,
    #[serde(default)]
    pub sanitizer_rev: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSessionSyncLedger {
    pub version: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, SyncedHostSessionEntry>,
}

impl Default for HostSessionSyncLedger {
    fn default() -> Self {
        Self {
            version: HOST_SESSION_SYNC_LEDGER_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSessionSyncReport {
    pub imported: usize,
    pub refreshed: usize,
    pub skipped_unchanged: usize,
    pub skipped_diverged: usize,
    pub skipped_errors: usize,
}

fn parse_auto_import_host_sessions_value(raw: Option<&str>) -> bool {
    match raw {
        Some(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        None => true,
    }
}

fn parse_host_session_sync_limit_value(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_HOST_SESSION_SYNC_LIMIT)
        .clamp(MIN_HOST_SESSION_SYNC_LIMIT, MAX_HOST_SESSION_SYNC_LIMIT)
}

/// Returns `false` when `BERTH_AUTO_IMPORT_HOST_SESSIONS` is explicitly disabled
/// (`0`, `false`, `no`, `off`), and `true` otherwise.
pub fn auto_import_host_sessions_enabled() -> bool {
    let val = std::env::var("BERTH_AUTO_IMPORT_HOST_SESSIONS").ok();
    parse_auto_import_host_sessions_value(val.as_deref())
}

/// Parses `BERTH_HOST_SESSION_SYNC_LIMIT` (default `30`, clamped to `1..=100`).
pub fn host_session_sync_limit_from_env() -> usize {
    let val = std::env::var("BERTH_HOST_SESSION_SYNC_LIMIT").ok();
    parse_host_session_sync_limit_value(val.as_deref())
}

fn normalize_exact_workspace_lexical(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    #[cfg(unix)]
    {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            let rebuilt: PathBuf = Path::new(trimmed).components().collect();
            rebuilt.to_string_lossy().into_owned()
        }
    }
    #[cfg(not(unix))]
    {
        let slash = raw.replace('\\', "/");
        let trimmed = slash.trim_end_matches('/');
        let norm = if trimmed.is_empty() {
            "/".to_string()
        } else if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
            format!("{trimmed}/")
        } else {
            trimmed.to_string()
        };
        norm.to_ascii_lowercase()
    }
}

fn target_workspace_ledger_key(target_workspace: &Path) -> String {
    normalize_exact_workspace_lexical(&target_workspace.to_string_lossy())
}

fn host_sync_ledger_entry_key(
    target_agent: &str,
    target_workspace: &Path,
    host_session_id: &str,
) -> String {
    let target_ws_key = target_workspace_ledger_key(target_workspace);
    format!("{target_agent}:{target_ws_key}:{host_session_id}")
}

fn host_sync_ledger_entry_key_for_provider_root(
    target_agent: &str,
    target_workspace: &Path,
    host_session_id: &str,
    real_home: &Path,
    provider_root: &Path,
) -> String {
    let base = host_sync_ledger_entry_key(target_agent, target_workspace, host_session_id);
    let default_root = match target_agent {
        "claude" => real_home.join(".claude"),
        "codex" => real_home.join(".codex"),
        "grok" => real_home.join(".grok"),
        _ => return base,
    };
    let is_default = provider_root == default_root
        || match (
            fs::canonicalize(provider_root),
            fs::canonicalize(&default_root),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
    if is_default {
        base
    } else {
        let root_key = normalize_exact_workspace_lexical(&provider_root.to_string_lossy());
        format!("{base}@{root_key}")
    }
}

fn host_source_path_belongs_to_provider_root(
    agent: &str,
    source_path: &str,
    provider_root: &Path,
) -> bool {
    if source_path.trim().is_empty() {
        return true;
    }
    // R5 P2-03: Check the provider's actual transcript store subdirectory
    // (`<provider_root>/projects` for Claude, `<provider_root>/sessions` for
    // Codex/Grok) so a relocated profile nested inside the default home (e.g.
    // `CODEX_HOME=~/.codex/profiles/work`) NEVER contaminates `~/.codex`!
    let expected_sub = match agent {
        "claude" => provider_root.join("projects"),
        "codex" | "grok" => provider_root.join("sessions"),
        _ => provider_root.to_path_buf(),
    };
    let src = Path::new(source_path);
    if src.starts_with(&expected_sub) {
        return true;
    }
    match (fs::canonicalize(src), fs::canonicalize(&expected_sub)) {
        (Ok(a), Ok(b)) => a.starts_with(b),
        _ => false,
    }
}

struct HostWorkspaceMatcher {
    paths: Vec<PathBuf>,
    canonical: Option<PathBuf>,
    lexical_keys: Vec<String>,
}

fn host_workspace_variants(host_workspace: &Path) -> HostWorkspaceMatcher {
    let mut paths = vec![host_workspace.to_path_buf()];
    let canonical = fs::canonicalize(host_workspace).ok();
    if let Some(ref canon) = canonical
        && canon != host_workspace
    {
        paths.push(canon.clone());
    }
    let mut lexical_keys = Vec::new();
    for p in &paths {
        let k = normalize_exact_workspace_lexical(&p.to_string_lossy());
        if !k.is_empty() && !lexical_keys.contains(&k) {
            lexical_keys.push(k);
        }
    }
    HostWorkspaceMatcher {
        paths,
        canonical,
        lexical_keys,
    }
}

fn host_row_matches_workspace(row: &UnifiedSessionRow, matcher: &HostWorkspaceMatcher) -> bool {
    if row.workspace.is_empty() || matcher.lexical_keys.is_empty() {
        return false;
    }
    let row_path = Path::new(&row.workspace);
    match (fs::canonicalize(row_path).ok(), matcher.canonical.as_ref()) {
        (Some(row_canon), Some(host_canon)) => {
            #[cfg(unix)]
            {
                row_canon == *host_canon
            }
            #[cfg(not(unix))]
            {
                normalize_exact_workspace_lexical(&row_canon.to_string_lossy())
                    == normalize_exact_workspace_lexical(&host_canon.to_string_lossy())
            }
        }
        (Some(row_canon), None) => {
            let rk = normalize_exact_workspace_lexical(&row_canon.to_string_lossy());
            !rk.is_empty() && matcher.lexical_keys.contains(&rk)
        }
        (None, _) => {
            let rk = normalize_exact_workspace_lexical(&row.workspace);
            !rk.is_empty() && matcher.lexical_keys.contains(&rk)
        }
    }
}

fn quick_extract_claude_session_id_hint(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok).take(8) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str())
            && !sid.trim().is_empty()
        {
            return Some(sid.to_string());
        }
    }
    None
}

fn quick_inspect_host_codex_rollout(
    path: &Path,
    db_titles: &std::collections::HashMap<String, (String, String, bool)>,
) -> Option<UnifiedSessionRow> {
    let smeta = fs::symlink_metadata(path).ok()?;
    if smeta.file_type().is_symlink() || !smeta.is_file() || smeta.len() == 0 {
        return None;
    }
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    let size_bytes = meta.len();
    if size_bytes == 0 {
        return None;
    }
    let updated_at = file_mtime_utc(&meta);
    let (head, _) = read_head_and_tail_lines_from_file(file, 28, 0).ok()?;

    let fallback_sid = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".jsonl"))
        .unwrap_or("")
        .to_string();
    let mut session_id = String::new();
    let mut workspace = String::new();
    let mut git_branch = String::new();
    let mut title = String::new();
    let mut msg_count = 0usize;

    for line in &head {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        match v.get("type").and_then(|x| x.as_str()) {
            Some("session_meta") => {
                if let Some(p) = v.get("payload") {
                    // Exclude Codex internal subagent rollouts (same rule as Codex::list_sessions_in_home).
                    if p.pointer("/source/subagent").is_some() {
                        return None;
                    }
                    if session_id.is_empty()
                        && let Some(id) = p.get("id").and_then(|x| x.as_str())
                        && !id.trim().is_empty()
                    {
                        session_id = id.to_string();
                    }
                    if workspace.is_empty()
                        && let Some(c) = p.get("cwd").and_then(|x| x.as_str())
                    {
                        workspace = c.to_string();
                    }
                    if git_branch.is_empty()
                        && let Some(gb) = p.pointer("/git/branch").and_then(|x| x.as_str())
                    {
                        git_branch = gb.to_string();
                    }
                }
            }
            Some("event_msg")
                if v.pointer("/payload/type").and_then(|x| x.as_str()) == Some("user_message") =>
            {
                msg_count += 1;
                if title.is_empty()
                    && let Some(m) = v.pointer("/payload/message").and_then(|x| x.as_str())
                {
                    title = truncate_title(m, 90);
                }
            }
            Some("response_item")
                if v.pointer("/payload/role").and_then(|x| x.as_str()) == Some("user") =>
            {
                msg_count += 1;
                if title.is_empty()
                    && let Some(txt) = extract_quick_text(v.pointer("/payload/content"))
                {
                    title = truncate_title(&txt, 90);
                }
            }
            _ => {}
        }
    }

    if session_id.is_empty() {
        session_id = fallback_sid;
    }
    if session_id.is_empty() {
        return None;
    }
    let db_row = db_titles.get(&session_id);
    if let Some((db_title, db_cwd, _)) = db_row {
        if !db_title.trim().is_empty() {
            title = db_title.clone();
        }
        if workspace.is_empty() && !db_cwd.trim().is_empty() {
            workspace = db_cwd.clone();
        }
    }
    let pinned = db_row.is_some_and(|(_, _, p)| *p);
    if title.trim().is_empty() {
        title = format!("codex/{}", session_id.chars().take(12).collect::<String>());
    }

    Some(UnifiedSessionRow {
        session_id,
        provider: "codex".to_string(),
        origin: SessionOrigin::Host,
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

fn sorted_non_symlink_subdirs_desc(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            let name = e.file_name().to_str()?.to_string();
            Some((name, path))
        })
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    dirs.into_iter().map(|(_, p)| p).collect()
}

/// Fast, bounded, host-only, workspace-scoped session discovery for automatic pre-launch sync.
/// Strictly scans ONLY `real_home` for `target_agent` sessions matching `host_workspace`
/// (never scanning unrelated host projects, Berth cages, or cloud/local vault caches, and
/// skipping symlinks at every directory/file level).
pub fn discover_host_workspace_sessions(
    real_home: &Path,
    target_agent: &str,
    host_workspace: &Path,
    limit: usize,
) -> Vec<UnifiedSessionRow> {
    if limit == 0 || !real_home.is_dir() {
        return Vec::new();
    }
    let Ok(agent) = canonical_agent_name(target_agent) else {
        return Vec::new();
    };
    let ws_matcher = host_workspace_variants(host_workspace);
    let mut rows: Vec<UnifiedSessionRow> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    match agent {
        "claude" => {
            let claude_dir =
                crate::vm::host_session_store::resolve_native_provider_home("claude", real_home);
            let projects_dir = claude_dir.join("projects");
            if !is_real_dir_no_symlink(&claude_dir) || !is_real_dir_no_symlink(&projects_dir) {
                return rows;
            }
            let mut dir_keys: Vec<String> = Vec::new();
            for ws in &ws_matcher.paths {
                let k = project_dir_key(ws);
                if !dir_keys.contains(&k) {
                    dir_keys.push(k);
                }
            }
            let mut candidates: Vec<(SystemTime, PathBuf)> = Vec::new();
            for dir_key in dir_keys {
                let pdir = projects_dir.join(&dir_key);
                if !is_real_dir_no_symlink(&pdir) {
                    continue;
                }
                let Ok(entries) = fs::read_dir(&pdir) else {
                    continue;
                };
                for ent in entries.flatten() {
                    let path = ent.path();
                    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !fname.ends_with(".jsonl") || fname.starts_with("agent-") {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                        continue;
                    }
                    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                    candidates.push((mtime, path));
                }
            }
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for (_, path) in candidates {
                if rows.len() >= limit {
                    break;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let sid =
                    quick_extract_claude_session_id_hint(&path).unwrap_or_else(|| stem.to_string());
                if sid.trim().is_empty() || seen_ids.contains(&sid) {
                    continue;
                }
                if let Some(row) =
                    quick_inspect_claude_jsonl(&sid, &path, SessionOrigin::Host, None)
                {
                    if !row.workspace.is_empty() && !host_row_matches_workspace(&row, &ws_matcher) {
                        continue;
                    }
                    seen_ids.insert(row.session_id.clone());
                    rows.push(row);
                }
            }
        }
        "grok" => {
            let grok_dir =
                crate::vm::host_session_store::resolve_native_provider_home("grok", real_home);
            let sessions_root = grok_dir.join("sessions");
            if !is_real_dir_no_symlink(&grok_dir) || !is_real_dir_no_symlink(&sessions_root) {
                return rows;
            }
            let mut group_names: Vec<String> = Vec::new();
            for ws in &ws_matcher.paths {
                let (gname, _) = crate::providers::grok::group_dir_name(ws);
                if !group_names.contains(&gname) {
                    group_names.push(gname);
                }
            }
            let mut candidates: Vec<(SystemTime, PathBuf, PathBuf)> = Vec::new();
            for gname in group_names {
                let group_dir = sessions_root.join(&gname);
                if !is_real_dir_no_symlink(&group_dir) {
                    continue;
                }
                let Ok(entries) = fs::read_dir(&group_dir) else {
                    continue;
                };
                for ent in entries.flatten() {
                    let sdir = ent.path();
                    if !is_real_dir_no_symlink(&sdir) {
                        continue;
                    }
                    let updates = sdir.join("updates.jsonl");
                    let Ok(meta) = fs::symlink_metadata(&updates) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                        continue;
                    }
                    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                    candidates.push((mtime, group_dir.clone(), sdir));
                }
            }
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(&b.2)));
            for (_, group_dir, sdir) in candidates {
                if rows.len() >= limit {
                    break;
                }
                if let Some(row) =
                    inspect_grok_session_dir(&group_dir, &sdir, &SessionOrigin::Host, None, true)
                {
                    if !host_row_matches_workspace(&row, &ws_matcher) {
                        continue;
                    }
                    if seen_ids.insert(row.session_id.clone()) {
                        rows.push(row);
                    }
                }
            }
        }
        "codex" => {
            let codex_dir =
                crate::vm::host_session_store::resolve_native_provider_home("codex", real_home);
            let sessions_root = codex_dir.join("sessions");
            if !is_real_dir_no_symlink(&codex_dir) || !is_real_dir_no_symlink(&sessions_root) {
                return rows;
            }
            let db_titles = Codex::read_thread_titles_in_home(&codex_dir);
            let mut stat_budget = CODEX_HOST_SCAN_CAP;
            let mut dir_entry_budget = CODEX_HOST_SCAN_CAP.saturating_mul(4);
            let mut candidate_files: Vec<(SystemTime, PathBuf)> = Vec::new();
            'years: for year_dir in sorted_non_symlink_subdirs_desc(&sessions_root) {
                for month_dir in sorted_non_symlink_subdirs_desc(&year_dir) {
                    for day_dir in sorted_non_symlink_subdirs_desc(&month_dir) {
                        if stat_budget == 0 || dir_entry_budget == 0 {
                            break 'years;
                        }
                        let Ok(entries) = fs::read_dir(&day_dir) else {
                            continue;
                        };
                        for ent in entries.flatten() {
                            if stat_budget == 0 || dir_entry_budget == 0 {
                                break 'years;
                            }
                            dir_entry_budget -= 1;
                            let path = ent.path();
                            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                                continue;
                            };
                            if !name.starts_with("rollout-") || !name.ends_with(".jsonl") {
                                continue;
                            }
                            stat_budget -= 1;
                            let Ok(meta) = fs::symlink_metadata(&path) else {
                                continue;
                            };
                            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                                continue;
                            }
                            candidate_files.push((meta.modified().unwrap_or(UNIX_EPOCH), path));
                        }
                    }
                }
            }
            candidate_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for (_, path) in candidate_files {
                if let Some(row) = quick_inspect_host_codex_rollout(&path, &db_titles) {
                    if !host_row_matches_workspace(&row, &ws_matcher) {
                        continue;
                    }
                    if seen_ids.insert(row.session_id.clone()) {
                        rows.push(row);
                    }
                }
            }
        }
        "agy" => {
            let gemini_dir = real_home.join(".gemini");
            let agy_dir = gemini_dir.join("antigravity-cli");
            if !is_real_dir_no_symlink(&gemini_dir) || !is_real_dir_no_symlink(&agy_dir) {
                return rows;
            }
            let mut raw = Vec::new();
            let empty_cloud = std::collections::HashMap::new();
            let empty_labels = SessionLabelsStore::default();
            collect_agy_sessions(
                &agy_dir,
                &SessionOrigin::Host,
                None,
                &empty_cloud,
                &empty_labels,
                &mut raw,
            );
            for row in raw {
                if host_row_matches_workspace(&row, &ws_matcher)
                    && seen_ids.insert(row.session_id.clone())
                {
                    rows.push(row);
                }
            }
        }
        _ => {}
    }

    rows.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    rows.truncate(limit);
    rows
}

fn system_time_to_secs_nanos(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs() as i64;
            let nanos = d.subsec_nanos();
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000_000_000 - nanos)
            }
        }
    }
}

fn compute_clamped_host_sync_mtime(host_mtime: SystemTime) -> SystemTime {
    let max_allowed = SystemTime::now()
        .checked_sub(HOST_SYNC_MTIME_SAFETY_MARGIN)
        .unwrap_or(UNIX_EPOCH);
    if host_mtime < max_allowed {
        host_mtime
    } else {
        max_allowed
    }
}

fn cage_rel_segments(rel_path: &str) -> Result<Vec<&str>> {
    let mut segs = Vec::new();
    for part in rel_path.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains('\\')
            || part.contains('\0')
        {
            bail!("invalid cage relative path `{rel_path}`");
        }
        segs.push(part);
    }
    if segs.is_empty() {
        bail!("empty cage relative path");
    }
    Ok(segs)
}

fn cage_rel_string_from_path(home_dir: &Path, abs_path: &Path) -> Result<String> {
    let rel = abs_path.strip_prefix(home_dir).map_err(|_| {
        anyhow::anyhow!(
            "written session file {} is outside cage home {}",
            abs_path.display(),
            home_dir.display()
        )
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    anyhow::anyhow!("non-UTF-8 path component in {}", abs_path.display())
                })?;
                if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') {
                    bail!("unsafe cage relative component `{s}`");
                }
                parts.push(s);
            }
            _ => bail!("non-normal path component in {}", abs_path.display()),
        }
    }
    if parts.is_empty() {
        bail!("empty relative path for {}", abs_path.display());
    }
    Ok(parts.join("/"))
}

fn join_cage_rel_path(home_dir: &Path, rel_path: &str) -> Result<PathBuf> {
    let segs = cage_rel_segments(rel_path)?;
    let mut p = home_dir.to_path_buf();
    for s in segs {
        p.push(s);
    }
    Ok(p)
}

fn stat_cage_rel_file(home_dir: &Path, rel_path: &str) -> Result<Option<TrackedFileStat>> {
    let full = join_cage_rel_path(home_dir, rel_path)?;
    let Some(file) = crate::cage_fs::open_optional_regular_file_under_anchor(home_dir, &full)?
    else {
        return Ok(None);
    };
    let meta = file.metadata()?;
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let (mtime_secs, mtime_nanos) = system_time_to_secs_nanos(mtime);
    Ok(Some(TrackedFileStat {
        rel_path: rel_path.to_string(),
        mtime_secs,
        mtime_nanos,
        size: meta.len(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CageFilesState {
    AllPresent,
    AllMissing,
    PartialOrInaccessible,
}

fn inspect_cage_files_state(home_dir: &Path, rel_paths: &[String]) -> CageFilesState {
    if rel_paths.is_empty() {
        return CageFilesState::PartialOrInaccessible;
    }
    let mut present = 0usize;
    let mut missing = 0usize;
    for rel in rel_paths {
        match stat_cage_rel_file(home_dir, rel) {
            Ok(Some(_)) => present += 1,
            Ok(None) => missing += 1,
            Err(_) => return CageFilesState::PartialOrInaccessible,
        }
    }
    if present == rel_paths.len() {
        CageFilesState::AllPresent
    } else if missing == rel_paths.len() {
        CageFilesState::AllMissing
    } else {
        CageFilesState::PartialOrInaccessible
    }
}

fn cage_files_still_exist(home_dir: &Path, rel_paths: &[String]) -> bool {
    inspect_cage_files_state(home_dir, rel_paths) == CageFilesState::AllPresent
}

fn cage_copy_is_unmodified(home_dir: &Path, written_stats: &[TrackedFileStat]) -> bool {
    !written_stats.is_empty()
        && written_stats.iter().all(|expected| {
            matches!(
                stat_cage_rel_file(home_dir, &expected.rel_path),
                Ok(Some(actual)) if actual == *expected
            )
        })
}

fn resume_id_matches_cage_session(
    protected_resume_id: Option<&str>,
    cage_session_id: &str,
) -> bool {
    let Some(req) = protected_resume_id.filter(|s| !s.is_empty()) else {
        return false;
    };
    cage_session_id == req || (req.len() >= 8 && cage_session_id.starts_with(req))
}

fn delete_cage_rel_files(home_dir: &Path, rel_paths: &[String], target_agent: &str) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();
    let mut parent_dirs: Vec<Vec<String>> = Vec::new();
    for rel in rel_paths {
        let segs = match cage_rel_segments(rel) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("{rel}: {e}"));
                continue;
            }
        };
        let Some((filename, dir_segs)) = segs.split_last() else {
            continue;
        };
        if let Err(e) =
            crate::cage_fs::remove_optional_file_under_cage_dir(home_dir, dir_segs, filename)
        {
            errors.push(format!("{rel}: {e}"));
        }
        if target_agent == "agy" && filename.ends_with(".db") {
            for suffix in ["-wal", "-shm"] {
                let sidecar = format!("{filename}{suffix}");
                let _ = crate::cage_fs::remove_optional_file_under_cage_dir(
                    home_dir, dir_segs, &sidecar,
                );
            }
        }
        if matches!(target_agent, "grok" | "agy") && !dir_segs.is_empty() {
            parent_dirs.push(dir_segs.iter().map(|s| (*s).to_string()).collect());
        }
    }
    // Best-effort remove now-empty per-session directories for Grok (`sessions/<group>/<sid>`)
    // and Antigravity (`brain/<sid>/.system_generated/logs`).
    for dir_segs in parent_dirs {
        if target_agent == "grok" && dir_segs.len() == 4 && dir_segs[0] == ".grok" {
            let parent: Vec<&str> = dir_segs[..3].iter().map(String::as_str).collect();
            let _ =
                crate::cage_fs::remove_empty_dir_under_cage_dir(home_dir, &parent, &dir_segs[3]);
        } else if target_agent == "agy" && dir_segs.len() >= 5 && dir_segs[0] == ".gemini" {
            // Walk up `logs` -> `.system_generated` -> `<sid>` under `brain/`.
            for depth in (3..dir_segs.len()).rev() {
                let parent: Vec<&str> = dir_segs[..depth].iter().map(String::as_str).collect();
                let _ = crate::cage_fs::remove_empty_dir_under_cage_dir(
                    home_dir,
                    &parent,
                    &dir_segs[depth],
                );
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!(
            "failed to remove {} cage session file(s): {}",
            errors.len(),
            errors.join("; ")
        )
    }
}

fn load_host_session_sync_ledger(cage_root: &Path) -> Result<HostSessionSyncLedger> {
    let path = cage_root.join(HOST_SESSION_SYNC_LEDGER_FILE);
    match fs::symlink_metadata(&path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                bail!(
                    "refusing symlinked or non-regular host-session sync ledger {}",
                    path.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HostSessionSyncLedger::default());
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("stat host-session sync ledger {}", path.display()));
        }
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("read host-session sync ledger {}", path.display()))?;
    let ledger: HostSessionSyncLedger = serde_json::from_str(&raw)
        .with_context(|| format!("parse host-session sync ledger {}", path.display()))?;
    if ledger.version != HOST_SESSION_SYNC_LEDGER_VERSION {
        bail!(
            "unsupported host-session sync ledger version {} (expected {}) in {}",
            ledger.version,
            HOST_SESSION_SYNC_LEDGER_VERSION,
            path.display()
        );
    }
    Ok(ledger)
}

fn save_host_session_sync_ledger(cage_root: &Path, ledger: &HostSessionSyncLedger) -> Result<()> {
    let path = cage_root.join(HOST_SESSION_SYNC_LEDGER_FILE);
    if let Ok(m) = fs::symlink_metadata(&path)
        && (m.file_type().is_symlink() || !m.is_file())
    {
        bail!(
            "refusing to overwrite symlinked or non-regular host-session sync ledger {}",
            path.display()
        );
    }
    let bytes = serde_json::to_vec_pretty(ledger)?;
    write_private_file_atomic(&path, &bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// Read-only helper for `rebind_continue`: returns `true` ONLY when `abs_path` inside
/// `cage_home` matches a tracked file in the cage's host-session sync ledger AND its
/// current `(mtime_secs, mtime_nanos, size)` on disk is still identical to what sync wrote
/// (meaning no live launch turn has modified or appended to this synced file).
pub fn is_untouched_synced_host_file(cage_root: &Path, cage_home: &Path, abs_path: &Path) -> bool {
    let Ok(rel_path) = cage_rel_string_from_path(cage_home, abs_path) else {
        return false;
    };
    let Ok(ledger) = load_host_session_sync_ledger(cage_root) else {
        return false;
    };
    let mut matching_stats: Vec<&TrackedFileStat> = Vec::new();
    for entry in ledger.entries.values() {
        for st in &entry.cage_written_stats {
            if st.rel_path == rel_path {
                matching_stats.push(st);
            }
        }
    }
    if matching_stats.is_empty() {
        return false;
    }
    let Ok(Some(actual)) = stat_cage_rel_file(cage_home, &rel_path) else {
        return false;
    };
    matching_stats
        .into_iter()
        .any(|expected| *expected == actual)
}

fn clamp_written_cage_files(
    cage_home_dir: &Path,
    written_paths: &[PathBuf],
    host_mtime: SystemTime,
) -> Result<(Vec<String>, Vec<TrackedFileStat>)> {
    let clamped_mtime = compute_clamped_host_sync_mtime(host_mtime);
    let mut rel_paths = Vec::with_capacity(written_paths.len());
    let mut stats = Vec::with_capacity(written_paths.len());
    for abs_path in written_paths {
        let rel = cage_rel_string_from_path(cage_home_dir, abs_path)?;
        let meta = crate::cage_fs::set_regular_file_mtime_under_anchor(
            cage_home_dir,
            abs_path,
            clamped_mtime,
        )?;
        let actual_mtime = meta.modified().unwrap_or(clamped_mtime);
        let (mtime_secs, mtime_nanos) = system_time_to_secs_nanos(actual_mtime);
        stats.push(TrackedFileStat {
            rel_path: rel.clone(),
            mtime_secs,
            mtime_nanos,
            size: meta.len(),
        });
        rel_paths.push(rel);
    }
    Ok((rel_paths, stats))
}

fn host_file_stat(path: &Path) -> Result<(SystemTime, i64, u32, u64)> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat host session file {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing symlinked or non-regular host session file {}",
            path.display()
        );
    }
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let (secs, nanos) = system_time_to_secs_nanos(mtime);
    Ok((mtime, secs, nanos, meta.len()))
}

fn host_aux_file_stat(
    target_agent: &str,
    src_path: &Path,
) -> (Option<SystemTime>, Option<i64>, Option<u32>, Option<u64>) {
    if target_agent != "grok" {
        return (None, None, None, None);
    }
    let Some(summary_path) = src_path.parent().map(|p| p.join("summary.json")) else {
        return (None, None, None, None);
    };
    match host_file_stat(&summary_path) {
        Ok((mtime, secs, nanos, size)) => (Some(mtime), Some(secs), Some(nanos), Some(size)),
        Err(_) => (None, None, None, None),
    }
}

/// Incrementally sanitizes and syncs recent workspace-scoped host native sessions into
/// `target_cage_home` BEFORE agent launch:
/// - Acquires per-cage exclusive flock `<cage_root>/.host-session-sync.lock`.
/// - Tracks synced copies in `<cage_root>/.berth-host-session-sync.json` (`0600`).
/// - Fails closed without overwriting if the ledger is symlinked, corrupt, or unsupported version.
/// - Skips unchanged host sessions with zero re-imports.
/// - Refreshes unmodified cage copies when the host session receives new turns (except when
///   `protected_resume_id` targets that cage copy or a sibling launch is active in this cage).
/// - Saves the updated ledger atomically BEFORE unlinking old files, and re-verifies old files
///   are still unmodified immediately before unlink so concurrent edits are never lost.
/// - Protects diverged or partially missing cage copies from ever being overwritten or deleted.
/// - Clamps written file mtimes to `min(host_mtime, now - 5s)` so native pickers show real
///   historical ordering AND `rebind_continue` never mistakes untouched synced files for live turns.
/// - Never mutates host originals and never deletes cage copies if host originals vanish.
/// - Strictly fail-soft: corrupt or empty host files never abort launch.
#[allow(clippy::too_many_arguments)]
pub fn sync_workspace_host_sessions_into_cage(
    paths: &BerthPaths,
    target_agent: &'static str,
    host_workspace: &Path,
    target_workspace: &Path,
    target_cage_home: &AccountCageHome,
    real_home: &Path,
    limit: usize,
    protected_resume_id: Option<&str>,
) -> HostSessionSyncReport {
    sync_workspace_host_sessions_into_cage_impl(
        paths,
        target_agent,
        host_workspace,
        target_workspace,
        target_cage_home,
        real_home,
        limit,
        protected_resume_id,
        None,
    )
}

type PreUnlinkHook<'a> = &'a mut dyn FnMut(&[String]);

#[allow(clippy::too_many_arguments)]
fn sync_workspace_host_sessions_into_cage_impl(
    paths: &BerthPaths,
    target_agent: &'static str,
    host_workspace: &Path,
    target_workspace: &Path,
    target_cage_home: &AccountCageHome,
    real_home: &Path,
    limit: usize,
    protected_resume_id: Option<&str>,
    mut pre_unlink_hook: Option<PreUnlinkHook<'_>>,
) -> HostSessionSyncReport {
    let mut report = HostSessionSyncReport::default();
    let effective_limit = limit.clamp(MIN_HOST_SESSION_SYNC_LIMIT, MAX_HOST_SESSION_SYNC_LIMIT);

    let _lock = match crate::cage_fs::acquire_cage_named_exclusive_lock(
        &target_cage_home.root_dir,
        HOST_SESSION_SYNC_LOCK_FILE,
    ) {
        Ok(lock) => lock,
        Err(_) => {
            report.skipped_errors += 1;
            return report;
        }
    };

    let mut ledger = match load_host_session_sync_ledger(&target_cage_home.root_dir) {
        Ok(l) => l,
        Err(_) => {
            report.skipped_errors += 1;
            return report;
        }
    };
    let mut ledger_dirty = false;
    let target_ws_key = target_workspace_ledger_key(target_workspace);
    let provider_root =
        crate::vm::host_session_store::resolve_native_provider_home(target_agent, real_home);
    let candidates =
        discover_host_workspace_sessions(real_home, target_agent, host_workspace, effective_limit);

    for row in candidates {
        let Some(src_path) = row.source_path.as_deref() else {
            report.skipped_errors += 1;
            continue;
        };
        let Ok((host_mtime, host_mtime_secs, host_mtime_nanos, host_size)) =
            host_file_stat(src_path)
        else {
            report.skipped_errors += 1;
            continue;
        };
        let (host_aux_mtime, host_aux_mtime_secs, host_aux_mtime_nanos, host_aux_size) =
            host_aux_file_stat(target_agent, src_path);
        let effective_host_mtime = host_aux_mtime.map_or(host_mtime, |aux| host_mtime.max(aux));

        let entry_key = host_sync_ledger_entry_key_for_provider_root(
            target_agent,
            target_workspace,
            &row.session_id,
            real_home,
            &provider_root,
        );
        let mut old_unmodified_paths: Option<Vec<String>> = None;

        if let Some(existing) = ledger.entries.get(&entry_key).cloned() {
            match inspect_cage_files_state(&target_cage_home.home_dir, &existing.cage_rel_paths) {
                CageFilesState::PartialOrInaccessible => {
                    report.skipped_diverged += 1;
                    continue;
                }
                CageFilesState::AllPresent => {
                    if existing.diverged {
                        report.skipped_diverged += 1;
                        continue;
                    }
                    if existing.sanitizer_rev == HOST_SESSION_SYNC_SANITIZER_REV
                        && existing.host_mtime_secs == host_mtime_secs
                        && existing.host_mtime_nanos == host_mtime_nanos
                        && existing.host_size == host_size
                        && existing.host_aux_mtime_secs == host_aux_mtime_secs
                        && existing.host_aux_mtime_nanos == host_aux_mtime_nanos
                        && existing.host_aux_size == host_aux_size
                    {
                        report.skipped_unchanged += 1;
                        continue;
                    }
                    if resume_id_matches_cage_session(
                        protected_resume_id,
                        &existing.cage_session_id,
                    ) {
                        report.skipped_diverged += 1;
                        continue;
                    }
                    if !cage_copy_is_unmodified(
                        &target_cage_home.home_dir,
                        &existing.cage_written_stats,
                    ) {
                        if let Some(mut_entry) = ledger.entries.get_mut(&entry_key) {
                            mut_entry.diverged = true;
                            ledger_dirty = true;
                        }
                        report.skipped_diverged += 1;
                        continue;
                    }
                    if crate::rebind_continue::has_any_active_launch(&target_cage_home.root_dir) {
                        report.skipped_diverged += 1;
                        continue;
                    }
                    old_unmodified_paths = Some(existing.cage_rel_paths.clone());
                }
                CageFilesState::AllMissing => {
                    // All tracked files were confirmed deleted; allow clean re-import.
                }
            }
        }

        let mut canonical = match load_canonical_session(paths, &row, &BundleDecryption::None) {
            Ok(sess) => sess,
            Err(_) => {
                report.skipped_errors += 1;
                continue;
            }
        };
        if canonical.messages.is_empty() {
            // Skip cleanly without counting as an error.
            continue;
        }
        canonical.workspace = Some(target_workspace.to_path_buf());

        let prepared = match write_canonical_into_cage(
            &canonical,
            target_agent,
            target_workspace,
            target_cage_home,
        ) {
            Ok(p) => p,
            Err(_) => {
                report.skipped_errors += 1;
                continue;
            }
        };

        let (cage_rel_paths, cage_written_stats) = match clamp_written_cage_files(
            &target_cage_home.home_dir,
            &prepared.written_paths,
            effective_host_mtime,
        ) {
            Ok(v) => v,
            Err(_) => {
                // Best-effort cleanup of newly written files on mtime/stat failure.
                let new_rels: Vec<String> = prepared
                    .written_paths
                    .iter()
                    .filter_map(|p| cage_rel_string_from_path(&target_cage_home.home_dir, p).ok())
                    .collect();
                let _ = delete_cage_rel_files(&target_cage_home.home_dir, &new_rels, target_agent);
                report.skipped_errors += 1;
                continue;
            }
        };

        let new_entry = SyncedHostSessionEntry {
            agent: target_agent.to_string(),
            target_workspace: target_ws_key.clone(),
            host_session_id: row.session_id.clone(),
            host_source_path: src_path.to_string_lossy().into_owned(),
            host_mtime_secs,
            host_mtime_nanos,
            host_size,
            host_aux_mtime_secs,
            host_aux_mtime_nanos,
            host_aux_size,
            cage_session_id: prepared.target_session_id,
            cage_rel_paths: cage_rel_paths.clone(),
            cage_written_stats,
            diverged: false,
            sanitizer_rev: HOST_SESSION_SYNC_SANITIZER_REV,
        };
        let prev_entry = ledger.entries.insert(entry_key.clone(), new_entry);

        // Persist the updated ledger atomically BEFORE deleting any old files.
        if save_host_session_sync_ledger(&target_cage_home.root_dir, &ledger).is_err() {
            if let Some(old) = prev_entry {
                ledger.entries.insert(entry_key, old);
            } else {
                ledger.entries.remove(&entry_key);
            }
            let _ =
                delete_cage_rel_files(&target_cage_home.home_dir, &cage_rel_paths, target_agent);
            report.skipped_errors += 1;
            continue;
        }
        ledger_dirty = false;

        if let Some(old_paths) = old_unmodified_paths {
            if let Some(hook) = pre_unlink_hook.as_deref_mut() {
                hook(&old_paths);
            }
            // Re-verify old files are STILL unmodified right before unlinking so any edit
            // arriving in the narrow refresh window is NEVER destroyed!
            let still_unmodified = prev_entry.as_ref().is_some_and(|old| {
                cage_copy_is_unmodified(&target_cage_home.home_dir, &old.cage_written_stats)
            });
            if !still_unmodified {
                if let Some(mut old) = prev_entry {
                    old.diverged = true;
                    ledger.entries.insert(entry_key, old);
                    let _ = save_host_session_sync_ledger(&target_cage_home.root_dir, &ledger);
                }
                let _ = delete_cage_rel_files(
                    &target_cage_home.home_dir,
                    &cage_rel_paths,
                    target_agent,
                );
                report.skipped_diverged += 1;
                continue;
            }
            let _ = delete_cage_rel_files(&target_cage_home.home_dir, &old_paths, target_agent);
            report.refreshed += 1;
        } else {
            report.imported += 1;
        }
    }

    if ledger_dirty {
        let _ = save_host_session_sync_ledger(&target_cage_home.root_dir, &ledger);
    }

    report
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
            &[
                "-p",
                "--prompt",
                "--model",
                "--effort",
                "--cwd",
                "--workspace",
            ],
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
                unique_matches
                    .into_iter()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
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

/// Checks whether `requested_id` is a verified guest-resident session recorded
/// in `<state_dir>/cages/<account_key>/sessions-mirror/` (exact match first,
/// then unique or ambiguous >=8-char prefix match, refusing symlinks at every
/// directory/file level) (R9 P1-07).
pub fn resolve_mirrored_cage_session_id(
    state_dir: &Path,
    account_key: &str,
    canonical_agent: &str,
    requested_id: &str,
) -> CageSessionLookup {
    // R10-P2-03: Validate the entire directory chain from `state_dir` (refusing
    // path separators/traversal in `account_key` and symlinks on `cages/`,
    // `cages/<account_key>/`, and `sessions-mirror/`) before accepting residency!
    if account_key.is_empty()
        || account_key.contains('/')
        || account_key.contains('\\')
        || account_key == "."
        || account_key == ".."
    {
        return CageSessionLookup::NotFound;
    }
    let cages_dir = state_dir.join("cages");
    let acct_dir = cages_dir.join(account_key);
    let mirror_root = acct_dir.join("sessions-mirror");
    if !is_real_dir_no_symlink(&cages_dir)
        || !is_real_dir_no_symlink(&acct_dir)
        || !is_real_dir_no_symlink(&mirror_root)
    {
        return CageSessionLookup::NotFound;
    }
    let slug = provider_slug_for_agent(canonical_agent);
    let mut rows = Vec::new();
    let empty_cloud = std::collections::HashMap::new();
    let empty_labels = SessionLabelsStore::default();
    collect_mirrored_cage_sessions(
        &mirror_root,
        &SessionOrigin::Cage(format!("{account_key}/vm-mirror")),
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
    MappedSyncedHostSession {
        source_session_id: String,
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

/// O(1) exact-ID lookup in the cage's host-session sync ledger, strictly bound
/// to the currently active native provider root (`CLAUDE_CONFIG_DIR`/`CLAUDE_HOME`/
/// `CODEX_HOME`/`GROK_HOME` or default) so a relocated profile can NEVER reuse a
/// synced entry from the default profile (or vice versa).
fn lookup_exact_synced_host_session_in_ledger(
    account_home: &AccountCageHome,
    target_agent: &str,
    target_workspace: &Path,
    requested_id: &str,
    real_home: &Path,
) -> Option<(String, String)> {
    let _lock = crate::cage_fs::acquire_cage_named_exclusive_lock(
        &account_home.root_dir,
        HOST_SESSION_SYNC_LOCK_FILE,
    )
    .ok()?;
    let ledger = load_host_session_sync_ledger(&account_home.root_dir).ok()?;
    let provider_root =
        crate::vm::host_session_store::resolve_native_provider_home(target_agent, real_home);
    let exact_key = host_sync_ledger_entry_key_for_provider_root(
        target_agent,
        target_workspace,
        requested_id,
        real_home,
        &provider_root,
    );
    let entry = ledger.entries.get(&exact_key)?;
    if !host_source_path_belongs_to_provider_root(
        target_agent,
        &entry.host_source_path,
        &provider_root,
    ) {
        return None;
    }
    if cage_files_still_exist(&account_home.home_dir, &entry.cage_rel_paths) {
        Some((entry.host_session_id.clone(), entry.cage_session_id.clone()))
    } else {
        None
    }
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
    let requested_id = found.session_id.as_str();
    let host_rows: Vec<&UnifiedSessionRow> = rows
        .iter()
        .filter(|r| {
            matches!(r.origin, SessionOrigin::Host)
                && canonical_agent_name(&r.provider).ok() == Some(target_agent)
        })
        .collect();

    // Serialize dedup check + materialization + ledger write under the cage sync lock
    // (after expensive host discovery has already completed outside the lock!).
    let _lock = match crate::cage_fs::acquire_cage_named_exclusive_lock(
        &account_home.root_dir,
        HOST_SESSION_SYNC_LOCK_FILE,
    ) {
        Ok(lock) => lock,
        Err(err) => {
            return AutoHostResumeOutcome::SkippedWithWarning {
                requested_id: found.session_id.clone(),
                reason: format!("failed to acquire cage host-session sync lock: {err}"),
            };
        }
    };
    let mut ledger = match load_host_session_sync_ledger(&account_home.root_dir) {
        Ok(l) => l,
        Err(err) => {
            return AutoHostResumeOutcome::SkippedWithWarning {
                requested_id: found.session_id.clone(),
                reason: format!("host-session sync ledger is unreadable or unsupported: {err}"),
            };
        }
    };
    let target_ws_key = target_workspace_ledger_key(guest_cwd);
    let provider_root =
        crate::vm::host_session_store::resolve_native_provider_home(target_agent, real_home);

    // 1. Re-check exact match in ledger under lock (O(1) lookup bound to `provider_root`,
    //    deduplicating concurrent H1 calls without crossing profiles!).
    let exact_key = host_sync_ledger_entry_key_for_provider_root(
        target_agent,
        guest_cwd,
        requested_id,
        real_home,
        &provider_root,
    );
    if let Some(entry) = ledger.entries.get(&exact_key)
        && host_source_path_belongs_to_provider_root(
            target_agent,
            &entry.host_source_path,
            &provider_root,
        )
        && cage_files_still_exist(&account_home.home_dir, &entry.cage_rel_paths)
    {
        let rewritten_args =
            rewrite_explicit_resume_arg(current_args, found, &entry.cage_session_id);
        return AutoHostResumeOutcome::MappedSyncedHostSession {
            source_session_id: entry.host_session_id.clone(),
            target_session_id: entry.cage_session_id.clone(),
            rewritten_args,
        };
    }

    // 2. Check exact match in discovered host rows.
    let exact_host: Vec<&UnifiedSessionRow> = host_rows
        .iter()
        .copied()
        .filter(|r| r.session_id == requested_id)
        .collect();
    let matched_row: &UnifiedSessionRow = if exact_host.len() > 1 {
        return AutoHostResumeOutcome::Ambiguous {
            requested_id: found.session_id.clone(),
            match_count: exact_host.len(),
        };
    } else if exact_host.len() == 1 {
        exact_host[0]
    } else if requested_id.len() >= 8 {
        // 3. Combined host + live-ledger prefix check for this `(target_agent, target_ws_key)`
        //    bound strictly to the active `provider_root`!
        let mut distinct_host_ids: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for (entry_key, entry) in &ledger.entries {
            let expected_entry_key = host_sync_ledger_entry_key_for_provider_root(
                target_agent,
                guest_cwd,
                &entry.host_session_id,
                real_home,
                &provider_root,
            );
            if entry_key == &expected_entry_key
                && entry.agent == target_agent
                && entry.target_workspace == target_ws_key
                && entry.host_session_id.starts_with(requested_id)
                && host_source_path_belongs_to_provider_root(
                    target_agent,
                    &entry.host_source_path,
                    &provider_root,
                )
                && cage_files_still_exist(&account_home.home_dir, &entry.cage_rel_paths)
            {
                distinct_host_ids.insert(entry.host_session_id.clone());
            }
        }
        let prefix_host_rows: Vec<&UnifiedSessionRow> = host_rows
            .iter()
            .copied()
            .filter(|r| r.session_id.starts_with(requested_id))
            .collect();
        for r in &prefix_host_rows {
            distinct_host_ids.insert(r.session_id.clone());
        }
        match distinct_host_ids.len() {
            0 => return AutoHostResumeOutcome::Unchanged,
            n if n > 1 => {
                return AutoHostResumeOutcome::Ambiguous {
                    requested_id: found.session_id.clone(),
                    match_count: n,
                };
            }
            _ => {
                let unique_host_id = distinct_host_ids.into_iter().next().unwrap_or_default();
                let unique_key = host_sync_ledger_entry_key_for_provider_root(
                    target_agent,
                    guest_cwd,
                    &unique_host_id,
                    real_home,
                    &provider_root,
                );
                if let Some(entry) = ledger.entries.get(&unique_key)
                    && host_source_path_belongs_to_provider_root(
                        target_agent,
                        &entry.host_source_path,
                        &provider_root,
                    )
                    && cage_files_still_exist(&account_home.home_dir, &entry.cage_rel_paths)
                {
                    let rewritten_args =
                        rewrite_explicit_resume_arg(current_args, found, &entry.cage_session_id);
                    return AutoHostResumeOutcome::MappedSyncedHostSession {
                        source_session_id: entry.host_session_id.clone(),
                        target_session_id: entry.cage_session_id.clone(),
                        rewritten_args,
                    };
                }
                let matched_for_id: Vec<&UnifiedSessionRow> = prefix_host_rows
                    .into_iter()
                    .filter(|r| r.session_id == unique_host_id)
                    .collect();
                if matched_for_id.len() > 1 {
                    return AutoHostResumeOutcome::Ambiguous {
                        requested_id: found.session_id.clone(),
                        match_count: matched_for_id.len(),
                    };
                }
                let Some(row) = matched_for_id.into_iter().next() else {
                    return AutoHostResumeOutcome::Unchanged;
                };
                row
            }
        }
    } else {
        return AutoHostResumeOutcome::Unchanged;
    };

    // 4. Materialize strictly under lock, clamp mtimes, and persist ledger entry atomically.
    let prepared = match materialize_session_into_cage(
        paths,
        matched_row,
        target_agent,
        guest_cwd,
        account_home,
        real_home,
        &BundleDecryption::None,
    ) {
        Ok(p) => p,
        Err(err) => {
            return AutoHostResumeOutcome::SkippedWithWarning {
                requested_id: found.session_id.clone(),
                reason: err.to_string(),
            };
        }
    };

    let (
        effective_host_mtime,
        host_mtime_secs,
        host_mtime_nanos,
        host_size,
        host_source_path,
        host_aux_mtime_secs,
        host_aux_mtime_nanos,
        host_aux_size,
    ) = match matched_row
        .source_path
        .as_deref()
        .and_then(|p| host_file_stat(p).ok().map(|st| (st, p)))
    {
        Some(((mtime, secs, nanos, size), p)) => {
            let (aux_mtime, aux_secs, aux_nanos, aux_size) = host_aux_file_stat(target_agent, p);
            let eff_mtime = aux_mtime.map_or(mtime, |aux| mtime.max(aux));
            (
                eff_mtime,
                secs,
                nanos,
                size,
                p.to_string_lossy().into_owned(),
                aux_secs,
                aux_nanos,
                aux_size,
            )
        }
        None => (
            SystemTime::now(),
            0,
            0,
            matched_row.size_bytes,
            String::new(),
            None,
            None,
            None,
        ),
    };

    let (cage_rel_paths, cage_written_stats) = match clamp_written_cage_files(
        &account_home.home_dir,
        &prepared.written_paths,
        effective_host_mtime,
    ) {
        Ok(v) => v,
        Err(err) => {
            let new_rels: Vec<String> = prepared
                .written_paths
                .iter()
                .filter_map(|p| cage_rel_string_from_path(&account_home.home_dir, p).ok())
                .collect();
            let _ = delete_cage_rel_files(&account_home.home_dir, &new_rels, target_agent);
            return AutoHostResumeOutcome::SkippedWithWarning {
                requested_id: found.session_id.clone(),
                reason: format!("failed to clamp synced session mtime: {err}"),
            };
        }
    };

    let entry_key = host_sync_ledger_entry_key_for_provider_root(
        target_agent,
        guest_cwd,
        &matched_row.session_id,
        real_home,
        &provider_root,
    );
    ledger.entries.insert(
        entry_key,
        SyncedHostSessionEntry {
            agent: target_agent.to_string(),
            target_workspace: target_ws_key,
            host_session_id: matched_row.session_id.clone(),
            host_source_path,
            host_mtime_secs,
            host_mtime_nanos,
            host_size,
            host_aux_mtime_secs,
            host_aux_mtime_nanos,
            host_aux_size,
            cage_session_id: prepared.target_session_id.clone(),
            cage_rel_paths: cage_rel_paths.clone(),
            cage_written_stats,
            diverged: false,
            sanitizer_rev: HOST_SESSION_SYNC_SANITIZER_REV,
        },
    );
    if let Err(err) = save_host_session_sync_ledger(&account_home.root_dir, &ledger) {
        let _ = delete_cage_rel_files(&account_home.home_dir, &cage_rel_paths, target_agent);
        return AutoHostResumeOutcome::SkippedWithWarning {
            requested_id: found.session_id.clone(),
            reason: format!("failed to persist host-session sync ledger: {err}"),
        };
    }

    let rewritten_args =
        rewrite_explicit_resume_arg(current_args, found, &prepared.target_session_id);
    AutoHostResumeOutcome::Imported {
        source_session_id: matched_row.session_id.clone(),
        target_session_id: prepared.target_session_id,
        rewritten_args,
        warnings: prepared.warnings,
    }
}

/// H1 auto-sanitized host session resume: when `current_args` specifies an explicit resume
/// session ID that does NOT already live inside `account_home`, first performs an O(1) exact-ID
/// lookup in the cage's synced host-session ledger (reusing any already-synced cage copy without
/// duplicating), otherwise discovers host sessions under `real_home` outside the lock, checks
/// combined host + ledger collisions under the cage sync lock, materializes a fresh sanitized
/// copy strictly into `account_home` (never writing to host), clamps its mtime & records it in
/// the ledger, and rewrites ONLY the session ID token in `current_args`.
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
    if let Ok(target_agent) = canonical_agent_name(canonical_agent)
        && let Some((host_session_id, cage_session_id)) = lookup_exact_synced_host_session_in_ledger(
            account_home,
            target_agent,
            guest_cwd,
            &found.session_id,
            real_home,
        )
    {
        let rewritten_args = rewrite_explicit_resume_arg(current_args, &found, &cage_session_id);
        return AutoHostResumeOutcome::MappedSyncedHostSession {
            source_session_id: host_session_id,
            target_session_id: cage_session_id,
            rewritten_args,
        };
    }
    let provider_slug = provider_slug_for_agent(canonical_agent);
    let mut host_rows = Vec::new();
    let empty_cloud = std::collections::HashMap::new();
    let empty_labels = SessionLabelsStore::default();
    collect_provider_homes(
        real_home,
        &SessionOrigin::Host,
        None,
        None,
        Some(provider_slug),
        &empty_cloud,
        &empty_labels,
        &mut host_rows,
    );
    auto_import_host_resume_with_rows(
        paths,
        canonical_agent,
        current_args,
        &found,
        &host_rows,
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
    crate::cage_fs::create_private_dir_all_0700(&staged_dir)?;
    let staged = staged_dir.join(fname);
    crate::cage_fs::write_private_file_0600(&staged, bytes)?;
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
            let bytes = crate::cage_fs::read_regular_file_under_anchor(
                anchor,
                src,
                crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
            )?;
            let tmp = crate::cage_fs::create_private_tempdir("berth-cage-src-")?;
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
                    || matches!(
                        sess.session_id.as_str(),
                        "transcript" | "unknown" | "session"
                    ))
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
    // P1 #26: Never silently fall back to a Cloud/Local vault backup when the
    // user explicitly selected a live Host or Cage session whose file vanished!
    if matches!(row.origin, SessionOrigin::Host | SessionOrigin::Cage(_)) {
        anyhow::bail!(
            "live {} session `{}/{}` is no longer present on disk; refusing silent fallback to backup snapshot (select the cloud/local snapshot row explicitly if desired)",
            row.origin.short_tag(),
            row.provider,
            row.session_id
        );
    }
    // Download from Berth Cloud Vault or read strictly from the matching local store partition.
    let vid = row.vault_id.as_deref().unwrap_or(&row.session_id);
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

    let tmp = crate::cage_fs::create_private_tempdir("berth-unpack-")?;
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
            || matches!(
                sess.session_id.as_str(),
                "transcript" | "unknown" | "session"
            ))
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
        let tmp = crate::cage_fs::create_private_tempdir("berth-zst-")?;
        let out = tmp.path().join("rollout.jsonl");
        crate::cage_fs::write_private_file_0600(&out, &decoded)?;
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
            if row.workspace.is_empty() {
                "-"
            } else {
                &row.workspace
            }
        ),
    ];
    if !row.git_branch.is_empty() {
        out.push(format!("Branch:    {}", row.git_branch));
    }
    if let Some(ref vid) = row.vault_id {
        out.push(format!(
            "Cloud:     {} {}",
            vid,
            if row.encrypted {
                "(E2EE)"
            } else {
                "(redacted)"
            }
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
    let guard =
        crate::host_mounts::SensitivePathGuard::new(&real_home, &paths.state_dir, &config_dir, &[]);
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
        print_plain_table(
            &initial_rows,
            discovery.quota.as_ref(),
            all_workspaces,
            &cwd,
        );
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
        .unwrap_or_else(|| {
            "Ready — / search · f agent · a scope · u upload · c convert · i preview · Enter resume"
                .into()
        });

    let berth_cfg: Option<BerthConfig> = load_config(paths).ok().flatten();
    let result: Result<TuiAction> = loop {
        let active_provider = providers_cycle[provider_idx];
        let filtered: Vec<UnifiedSessionRow> = discovery
            .rows
            .iter()
            .filter(|r| {
                if active_provider != "all"
                    && !matches_provider_filter(&r.provider, active_provider)
                {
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
        let Event::Key(KeyEvent {
            code, modifiers, ..
        }) = ev
        else {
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
                        entry.name = if new_name.is_empty() {
                            None
                        } else {
                            Some(new_name.clone())
                        };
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
                        break Ok(TuiAction::Resume {
                            row,
                            target_agent: "claude",
                        });
                    }
                }
                KeyCode::Char('2') | KeyCode::Char('x') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume {
                            row,
                            target_agent: "codex",
                        });
                    }
                }
                KeyCode::Char('3') | KeyCode::Char('a') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume {
                            row,
                            target_agent: "agy",
                        });
                    }
                }
                KeyCode::Char('4') | KeyCode::Char('g') => {
                    if let Some(row) = filtered.get(selected).cloned() {
                        break Ok(TuiAction::Resume {
                            row,
                            target_agent: "grok",
                        });
                    }
                }
                _ => {}
            },
            TuiInputMode::ConfirmDelete => match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(row) = filtered.get(selected) {
                        let is_snapshot_row = matches!(
                            row.origin,
                            SessionOrigin::CloudVault(_) | SessionOrigin::LocalStore(_)
                        );
                        if is_snapshot_row && let Some(ref vid) = row.vault_id {
                            let res = match &row.origin {
                                SessionOrigin::LocalStore(store_label) => {
                                    match row.local_store_cache_dir.as_deref() {
                                        Some(dir) => local_dir_delete(dir, vid).map(|_| None),
                                        None => Err(anyhow::anyhow!(
                                            "cannot delete `{vid}`: store `{store_label}` cache directory is not bound to this row"
                                        )),
                                    }
                                }
                                SessionOrigin::CloudVault(_) => {
                                    crate::vault_sync::berth_vault_delete_and_purge(paths, vid)
                                        .map(Some)
                                }
                                _ => unreachable!(),
                            };
                            match res {
                                Ok(new_q) => {
                                    if let Some(q) = new_q {
                                        discovery.quota = Some(q);
                                    }
                                    discovery = discover_unified_sessions(paths, true, None);
                                    status_msg = format!(
                                        "Tombstoned snapshot {} ({})",
                                        vid,
                                        row.origin.short_tag()
                                    );
                                }
                                Err(e) => status_msg = format!("Delete failed: {e}"),
                            }
                        } else {
                            status_msg =
                                "Select an explicit cloud/store snapshot row (press `v`) to delete"
                                    .into();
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
                        status_msg = if new_pin {
                            "Pinned session".into()
                        } else {
                            "Unpinned session".into()
                        };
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
                        if matches!(
                            row.origin,
                            SessionOrigin::CloudVault(_) | SessionOrigin::LocalStore(_)
                        ) && row.vault_id.is_some()
                        {
                            mode = TuiInputMode::ConfirmDelete;
                        } else {
                            status_msg =
                                "Only explicit cloud/store snapshot rows can be deleted with `d` (press `v`)"
                                    .into();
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
    execute!(
        stdout,
        terminal::Clear(terminal::ClearType::All),
        cursor::MoveTo(0, 0)
    )?;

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
        write!(
            stdout,
            "  (No sessions match current filter — press `a` for all workspaces or `/` to clear search)\r\n"
        )?;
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
            write!(
                stdout,
                "{}\r\n",
                truncate_title(&line, width.saturating_sub(1))
            )?;
        }
    }

    if show_preview {
        write!(stdout, "{}\r\n", "-".repeat(width.min(140)))?;
        if let Some(row) = rows.get(selected) {
            for pline in preview_session_tail(row, 4).into_iter().take(9) {
                write!(
                    stdout,
                    " {}\r\n",
                    truncate_title(&pline, width.saturating_sub(2))
                )?;
            }
        }
    }

    write!(stdout, "{}\r\n", "-".repeat(width.min(140)))?;
    match mode {
        TuiInputMode::Search => {
            write!(stdout, " Search: {search_query}_\r\n")?;
        }
        TuiInputMode::Rename => {
            write!(
                stdout,
                " Rename title (Enter save, Esc cancel): {input_buf}_\r\n"
            )?;
        }
        TuiInputMode::ConvertTarget => {
            write!(
                stdout,
                " Convert & Resume in Sandbox -> [1] Claude  [2] Codex  [3] Antigravity  [4] Grok  [Esc] Cancel\r\n"
            )?;
        }
        TuiInputMode::ConfirmDelete => {
            if let Some(row) = rows.get(selected) {
                let vid = row.vault_id.as_deref().unwrap_or(&row.session_id);
                write!(
                    stdout,
                    " Tombstone delete snapshot {} [{}]? [y] Yes / [n] Cancel\r\n",
                    vid,
                    row.origin.short_tag()
                )?;
            } else {
                write!(
                    stdout,
                    " Tombstone delete snapshot? [y] Yes / [n] Cancel\r\n"
                )?;
            }
        }
        TuiInputMode::Normal => {
            let search_hint = if search_query.is_empty() {
                String::new()
            } else {
                format!(" [filter: \"{search_query}\"]")
            };
            write!(
                stdout,
                " {}{}\r\n",
                truncate_title(status_msg, width.saturating_sub(2)),
                search_hint
            )?;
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
        let row_a_sub = make_row(
            &repo_a.join("sub").display().to_string(),
            Some(ws_a.clone()),
        );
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
        assert!(row_matches_workspace(
            &row_a,
            &key_a_sub,
            sub_ws_id.as_deref()
        ));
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
        let agy_log_dir = tmp.path().join(
            "cage-home-2/.gemini/antigravity-cli/brain/agy-real-id-42/.system_generated/logs",
        );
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
        assert_eq!(
            found_print.session_id,
            "deadbeef-1111-2222-3333-444455556666"
        );
        assert_eq!(
            rewrite_explicit_resume_arg(&cc_print, &found_print, "fresh-id"),
            vec!["-p", "--resume", "fresh-id", "continue"]
        );
        // True value-consuming flags like `--system-prompt` still consume their value token.
        assert!(
            extract_explicit_resume_arg(
                "claude",
                &[
                    "--system-prompt".into(),
                    "--resume".into(),
                    "not-a-flag".into()
                ]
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
        assert_eq!(
            found_cod_all.session_id,
            "019c3eae-94c3-7d73-9b2a-9edb18f1563b"
        );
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
                &[
                    "exec".into(),
                    "resume".into(),
                    "--all".into(),
                    "--last".into()
                ]
            )
            .is_none()
        );

        // Antigravity: `--conversation <id>` and `--conversation=<id>`
        let agy_args = vec![
            "--model".into(),
            "pro".into(),
            "--conversation=conv-12345678".into(),
        ];
        let found_agy = extract_explicit_resume_arg("agy", &agy_args).unwrap();
        assert_eq!(
            rewrite_explicit_resume_arg(&agy_args, &found_agy, "fresh-conv"),
            vec!["--model", "pro", "--conversation=fresh-conv"]
        );

        // Grok: `--resume <id>` / `-r <id>`
        let grok_args = vec![
            "-r".into(),
            "grok-12345678".into(),
            "--model".into(),
            "grok-4".into(),
        ];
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
        let acct = crate::cage_fs::prepare_account_cage_home(&state_dir, Some(808), &cage).unwrap();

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
            &paths, "claude", &args, &found, &host_rows, &guest_ws, &acct, &host_home,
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
        assert_ne!(
            target_session_id, host_cc_id,
            "must mint a fresh session ID"
        );
        assert_eq!(
            rewritten_args,
            vec![
                "--dangerously-skip-permissions",
                "--resume",
                &target_session_id
            ]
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
        let cage_files: Vec<PathBuf> =
            walkdir::WalkDir::new(acct.home_dir.join(".claude/projects"))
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
        let host_cod_file =
            host_cod_dir.join(format!("rollout-2026-12-20T01-00-00-{host_cod_id}.jsonl"));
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
            &paths, "codex", &cod_args, &cod_found, &cod_rows, &guest_ws, &acct, &host_home,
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
        assert_eq!(
            fs::read_to_string(&host_cod_file).unwrap(),
            host_cod_content
        );
        let cage_cod_files: Vec<PathBuf> =
            walkdir::WalkDir::new(acct.home_dir.join(".codex/sessions"))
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
        let acct = crate::cage_fs::prepare_account_cage_home(&state_dir, Some(809), &cage).unwrap();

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
        let unique_prefix_args = vec![
            "-p".into(),
            "--resume".into(),
            "aaaaaaaa-1111".into(),
            "go".into(),
        ];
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

    #[test]
    fn env_helpers_parse_opt_out_and_clamp_sync_limit() {
        assert!(parse_auto_import_host_sessions_value(None));
        assert!(parse_auto_import_host_sessions_value(Some("")));
        assert!(parse_auto_import_host_sessions_value(Some("1")));
        assert!(parse_auto_import_host_sessions_value(Some("true")));
        assert!(!parse_auto_import_host_sessions_value(Some("0")));
        assert!(!parse_auto_import_host_sessions_value(Some("false")));
        assert!(!parse_auto_import_host_sessions_value(Some("FALSE")));
        assert!(!parse_auto_import_host_sessions_value(Some(" no ")));
        assert!(!parse_auto_import_host_sessions_value(Some("off")));

        assert_eq!(parse_host_session_sync_limit_value(None), 30);
        assert_eq!(parse_host_session_sync_limit_value(Some("not-a-num")), 30);
        assert_eq!(parse_host_session_sync_limit_value(Some("0")), 1);
        assert_eq!(parse_host_session_sync_limit_value(Some("15")), 15);
        assert_eq!(parse_host_session_sync_limit_value(Some("999")), 100);
    }

    fn make_test_cage(state_dir: &Path, account_id: i64) -> AccountCageHome {
        let cage = crate::berth::LeaseCageProfile {
            cage_id: format!("cage-sync-{account_id}"),
            gate_epoch: 1,
            timezone: "UTC".into(),
            country_code: "US".into(),
            locale: "en_US.UTF-8".into(),
            accept_language: "en-US".into(),
            asn_class: "residential".into(),
            strict_mode: true,
        };
        crate::cage_fs::prepare_account_cage_home(state_dir, Some(account_id), &cage).unwrap()
    }

    fn write_host_claude_session(
        host_home: &Path,
        workspace: &Path,
        session_id: &str,
        user_text: &str,
        assistant_text: &str,
        mtime: SystemTime,
    ) -> PathBuf {
        let dir = host_home
            .join(".claude")
            .join("projects")
            .join(project_dir_key(workspace));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{session_id}.jsonl"));
        let body = format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": session_id,
                "cwd": workspace.to_string_lossy(),
                "uuid": "u-1",
                "timestamp": "2026-12-20T01:00:00.000Z",
                "message": {"role": "user", "content": user_text}
            }),
            serde_json::json!({
                "type": "assistant",
                "sessionId": session_id,
                "cwd": workspace.to_string_lossy(),
                "uuid": "a-1",
                "timestamp": "2026-12-20T01:00:05.000Z",
                "message": {
                    "id": "msg_host_secret_123",
                    "role": "assistant",
                    "model": "claude-opus-4-6",
                    "content": [
                        {"type": "thinking", "thinking": "private", "signature": "HOST_SIG_DO_NOT_LEAK"},
                        {"type": "text", "text": assistant_text}
                    ]
                }
            })
        );
        fs::write(&path, body).unwrap();
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(mtime).unwrap();
        path
    }

    fn write_host_codex_session(
        host_home: &Path,
        date_rel: &str,
        workspace: &Path,
        session_id: &str,
        user_text: &str,
        subagent: bool,
        mtime: SystemTime,
    ) -> PathBuf {
        let dir = host_home.join(".codex").join("sessions").join(date_rel);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("rollout-2026-12-20T01-00-00-{session_id}.jsonl"));
        let source_val = if subagent {
            serde_json::json!({"subagent": {"thread_spawn": {}}})
        } else {
            serde_json::json!("cli")
        };
        let body = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "type": "session_meta",
                "timestamp": "2026-12-20T01:00:00.000Z",
                "payload": {
                    "id": session_id,
                    "cwd": workspace.to_string_lossy(),
                    "model_provider": "openai",
                    "source": source_val
                }
            }),
            serde_json::json!({
                "type": "event_msg",
                "timestamp": "2026-12-20T01:00:01.000Z",
                "payload": {"type": "user_message", "message": user_text}
            }),
            serde_json::json!({
                "type": "response_item",
                "timestamp": "2026-12-20T01:00:02.000Z",
                "payload": {
                    "type": "reasoning",
                    "encrypted_content": "HOST_CODEX_ENCRYPTED_BLOB",
                    "summary": [{"type": "summary_text", "text": "plan"}]
                }
            })
        );
        fs::write(&path, body).unwrap();
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(mtime).unwrap();
        path
    }

    fn write_host_grok_session(
        host_home: &Path,
        workspace: &Path,
        session_id: &str,
        title: &str,
        user_text: &str,
        mtime: SystemTime,
    ) -> PathBuf {
        let (group_name, shortened) = crate::providers::grok::group_dir_name(workspace);
        let group_dir = host_home.join(".grok").join("sessions").join(&group_name);
        let sdir = group_dir.join(session_id);
        fs::create_dir_all(&sdir).unwrap();
        if shortened {
            fs::write(
                group_dir.join(".cwd"),
                workspace.to_string_lossy().as_bytes(),
            )
            .unwrap();
        }
        let summary = serde_json::json!({
            "info": {"id": session_id, "cwd": workspace.to_string_lossy()},
            "generated_title": title,
            "session_summary": title,
            "created_at": "2026-12-20T01:00:00.000Z",
            "updated_at": "2026-12-20T01:05:00.000Z",
            "last_active_at": "2026-12-20T01:05:00.000Z",
            "num_messages": 2,
            "num_chat_messages": 2,
            "current_model_id": "grok-build",
            "parent_session_id": "host-grok-parent-secret"
        });
        fs::write(
            sdir.join("summary.json"),
            serde_json::to_vec_pretty(&summary).unwrap(),
        )
        .unwrap();
        let updates_path = sdir.join("updates.jsonl");
        let lines = format!(
            "{}\n{}\n",
            serde_json::json!({
                "timestamp": 1_766_192_400,
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "user_message_chunk",
                        "content": {"type": "text", "text": user_text}
                    },
                    "_meta": {"eventId": "ev-1", "agentTimestampMs": 1_766_192_400_000i64}
                }
            }),
            serde_json::json!({
                "timestamp": 1_766_192_410,
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "Acknowledged from Grok"}
                    },
                    "_meta": {"eventId": "ev-2", "agentTimestampMs": 1_766_192_410_000i64}
                }
            })
        );
        fs::write(&updates_path, lines).unwrap();
        let f = fs::OpenOptions::new()
            .write(true)
            .open(&updates_path)
            .unwrap();
        f.set_modified(mtime).unwrap();
        updates_path
    }

    #[test]
    fn fast_workspace_host_discovery_filters_by_workspace_and_sidechains_for_claude_codex_grok() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let ws_target = tmp.path().join("ws-target");
        let ws_other = tmp.path().join("ws-other");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws_target).unwrap();
        fs::create_dir_all(&ws_other).unwrap();

        let t_old = SystemTime::now() - Duration::from_secs(7200);
        let t_new = SystemTime::now() - Duration::from_secs(3600);

        // Claude: 2 matching sessions + 1 sidechain `agent-*.jsonl` + 1 other workspace session
        write_host_claude_session(
            &host_home,
            &ws_target,
            "cc-old-1111",
            "old task",
            "ok",
            t_old,
        );
        write_host_claude_session(
            &host_home,
            &ws_target,
            "cc-new-2222",
            "new task",
            "ok",
            t_new,
        );
        write_host_claude_session(
            &host_home,
            &ws_target,
            "agent-sidechain-9999",
            "sidechain",
            "ok",
            SystemTime::now(),
        );
        write_host_claude_session(
            &host_home,
            &ws_other,
            "cc-other-3333",
            "other ws",
            "ok",
            t_new,
        );

        let cc_found = discover_host_workspace_sessions(&host_home, "claude", &ws_target, 10);
        let cc_ids: Vec<&str> = cc_found.iter().map(|r| r.session_id.as_str()).collect();
        assert_eq!(cc_ids, vec!["cc-new-2222", "cc-old-1111"]);

        // Codex: 2 matching rollouts across dates + 1 subagent rollout + 1 other workspace rollout
        write_host_codex_session(
            &host_home,
            "2026/12/19",
            &ws_target,
            "cod-old-1111",
            "old codex",
            false,
            t_old,
        );
        write_host_codex_session(
            &host_home,
            "2026/12/20",
            &ws_target,
            "cod-new-2222",
            "new codex",
            false,
            t_new,
        );
        write_host_codex_session(
            &host_home,
            "2026/12/21",
            &ws_target,
            "cod-sub-8888",
            "subagent codex",
            true,
            SystemTime::now(),
        );
        write_host_codex_session(
            &host_home,
            "2026/12/21",
            &ws_other,
            "cod-other-3333",
            "other codex",
            false,
            t_new,
        );

        let cod_found = discover_host_workspace_sessions(&host_home, "codex", &ws_target, 10);
        let cod_ids: Vec<&str> = cod_found.iter().map(|r| r.session_id.as_str()).collect();
        assert_eq!(cod_ids, vec!["cod-new-2222", "cod-old-1111"]);

        // Grok: 2 matching sessions + 1 other workspace session
        write_host_grok_session(
            &host_home,
            &ws_target,
            "grk-old-1111",
            "Old Grok",
            "old grok msg",
            t_old,
        );
        write_host_grok_session(
            &host_home,
            &ws_target,
            "grk-new-2222",
            "New Grok",
            "new grok msg",
            t_new,
        );
        write_host_grok_session(
            &host_home,
            &ws_other,
            "grk-other-3333",
            "Other Grok",
            "other grok msg",
            t_new,
        );

        let grok_found = discover_host_workspace_sessions(&host_home, "grok", &ws_target, 10);
        let grok_ids: Vec<&str> = grok_found.iter().map(|r| r.session_id.as_str()).collect();
        assert_eq!(grok_ids, vec!["grk-new-2222", "grk-old-1111"]);
        assert_eq!(grok_found[0].title, "New Grok");
        assert_eq!(grok_found[0].message_count, 2);

        // Limit cap is strictly enforced (newest-first)
        let capped = discover_host_workspace_sessions(&host_home, "claude", &ws_target, 1);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].session_id, "cc-new-2222");
    }

    #[cfg(unix)]
    #[test]
    fn incremental_host_session_sync_lifecycle_refresh_diverge_h1_reuse_and_rebind_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-sync");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 901);

        let hist_mtime = SystemTime::now() - Duration::from_secs(600);
        let brand_new_mtime = SystemTime::now();

        let host_cc_id = "11111111-aaaa-bbbb-cccc-222222222222";
        let host_cc_file = write_host_claude_session(
            &host_home,
            &ws,
            host_cc_id,
            "Initial host prompt",
            "Initial host answer",
            brand_new_mtime,
        );
        let host_cc_orig_bytes = fs::read(&host_cc_file).unwrap();

        let host_cod_id = "019c3eae-1111-7d73-9b2a-9edb18f1563b";
        let host_cod_file = write_host_codex_session(
            &host_home,
            "2026/12/20",
            &ws,
            host_cod_id,
            "Codex host task",
            false,
            hist_mtime,
        );
        let host_cod_orig_bytes = fs::read(&host_cod_file).unwrap();

        let host_grok_id = "33333333-4444-5555-6666-777777777777";
        let host_grok_file = write_host_grok_session(
            &host_home,
            &ws,
            host_grok_id,
            "Grok Sync Title",
            "Grok host question",
            brand_new_mtime,
        );
        let host_grok_orig_bytes = fs::read(&host_grok_file).unwrap();

        // Also plant an empty/malformed Claude file that must be skipped cleanly without aborting sync!
        let bad_cc = host_home
            .join(".claude/projects")
            .join(project_dir_key(&ws))
            .join("empty-or-corrupt.jsonl");
        fs::write(&bad_cc, "not valid json\n").unwrap();

        // --- 1. First sync across Claude, Codex, and Grok ---
        let r_cc1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_cc1.imported, 1);
        assert_eq!(r_cc1.refreshed, 0);
        assert_eq!(r_cc1.skipped_unchanged, 0);
        assert_eq!(r_cc1.skipped_diverged, 0);
        assert_eq!(r_cc1.skipped_errors, 0);

        let r_cod1 = sync_workspace_host_sessions_into_cage(
            &paths, "codex", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_cod1.imported, 1);

        let r_grok1 = sync_workspace_host_sessions_into_cage(
            &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_grok1.imported, 1);

        // Host originals MUST remain byte-for-byte untouched!
        assert_eq!(fs::read(&host_cc_file).unwrap(), host_cc_orig_bytes);
        assert_eq!(fs::read(&host_cod_file).unwrap(), host_cod_orig_bytes);
        assert_eq!(fs::read(&host_grok_file).unwrap(), host_grok_orig_bytes);

        // Verify sanitized fresh UUIDs, zero host signatures/secrets, and clamped mtime < now - 1s.
        let cc_ledger_key = host_sync_ledger_entry_key("claude", &ws, host_cc_id);
        let cod_ledger_key = host_sync_ledger_entry_key("codex", &ws, host_cod_id);
        let grok_ledger_key = host_sync_ledger_entry_key("grok", &ws, host_grok_id);
        let ledger1 = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        let cc_entry1 = ledger1.entries.get(&cc_ledger_key).unwrap();
        assert_ne!(cc_entry1.cage_session_id, host_cc_id);
        let cage_cc_path1 =
            join_cage_rel_path(&acct.home_dir, &cc_entry1.cage_rel_paths[0]).unwrap();
        let cage_cc_raw1 = fs::read_to_string(&cage_cc_path1).unwrap();
        assert!(!cage_cc_raw1.contains(host_cc_id));
        assert!(!cage_cc_raw1.contains("HOST_SIG_DO_NOT_LEAK"));
        assert!(!cage_cc_raw1.contains("msg_host_secret_123"));
        let cc_mtime1 = fs::metadata(&cage_cc_path1).unwrap().modified().unwrap();
        assert!(
            cc_mtime1 < SystemTime::now() - Duration::from_secs(1),
            "synced Claude mtime must be strictly < now - 1s"
        );

        let cod_entry1 = ledger1.entries.get(&cod_ledger_key).unwrap();
        assert_ne!(cod_entry1.cage_session_id, host_cod_id);
        let cage_cod_path1 =
            join_cage_rel_path(&acct.home_dir, &cod_entry1.cage_rel_paths[0]).unwrap();
        let cage_cod_raw1 = fs::read_to_string(&cage_cod_path1).unwrap();
        assert!(!cage_cod_raw1.contains(host_cod_id));
        assert!(!cage_cod_raw1.contains("HOST_CODEX_ENCRYPTED_BLOB"));
        assert!(cage_cod_raw1.contains("\"model_provider\":\"berth\""));
        let cod_mtime1 = fs::metadata(&cage_cod_path1).unwrap().modified().unwrap();
        assert!(cod_mtime1 < SystemTime::now() - Duration::from_secs(1));

        let grok_entry1 = ledger1.entries.get(&grok_ledger_key).unwrap();
        assert_ne!(grok_entry1.cage_session_id, host_grok_id);
        // Verify collect_grok_sessions reads back the synced cage Grok session cleanly!
        let mut cage_grok_rows = Vec::new();
        collect_grok_sessions(
            &acct.home_dir.join(".grok/sessions"),
            &SessionOrigin::Cage(acct.account_key.clone()),
            Some(&acct.home_dir),
            &std::collections::HashMap::new(),
            &SessionLabelsStore::default(),
            &mut cage_grok_rows,
        );
        assert_eq!(cage_grok_rows.len(), 1);
        assert_eq!(cage_grok_rows[0].session_id, grok_entry1.cage_session_id);
        assert_eq!(cage_grok_rows[0].title, "Grok Sync Title");

        // --- 2. `rebind_continue::inspect_cage_session` with `launch_started_at = Some(now)`
        //        MUST ignore ALL untouched auto-imported host sessions! ---
        let launch_started_at = SystemTime::now();
        let empty_codex_goals = crate::rebind_continue::PreLaunchCodexGoals::known_empty();
        for agent in ["claude", "codex", "grok"] {
            let detected = crate::rebind_continue::inspect_cage_session(
                agent,
                &acct.home_dir,
                &ws,
                Some(launch_started_at),
                &empty_codex_goals,
            );
            assert_eq!(
                detected.session_id, None,
                "untouched auto-imported {agent} host session must NOT be detected by rebind_continue (got {detected:?})"
            );
            assert_eq!(
                detected.state,
                crate::rebind_continue::SessionInterruptState::Turn1Unpersisted,
                "untouched auto-imported {agent} session should leave rebind_continue in Turn1Unpersisted"
            );
        }

        // --- 3. Second launch with unchanged host skips all (0 re-imports, 0 duplicates) ---
        let r_cc2 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(
            r_cc2,
            HostSessionSyncReport {
                imported: 0,
                refreshed: 0,
                skipped_unchanged: 1,
                skipped_diverged: 0,
                skipped_errors: 0,
            }
        );

        // --- 4. H1 `--resume <host_id>` (exact & 8+ char prefix) reuses already-synced cage session
        //        with ZERO duplication! ---
        let h1_args = vec!["--resume".into(), host_cc_id.into()];
        let h1_out =
            auto_import_host_resume_if_needed(&paths, "claude", &h1_args, &ws, &acct, &host_home);
        assert_eq!(
            h1_out,
            AutoHostResumeOutcome::MappedSyncedHostSession {
                source_session_id: host_cc_id.into(),
                target_session_id: cc_entry1.cage_session_id.clone(),
                rewritten_args: vec!["--resume".into(), cc_entry1.cage_session_id.clone()],
            }
        );
        let h1_prefix_args = vec!["--resume".into(), host_cc_id[..12].into()];
        let h1_prefix_out = auto_import_host_resume_if_needed(
            &paths,
            "claude",
            &h1_prefix_args,
            &ws,
            &acct,
            &host_home,
        );
        assert_eq!(
            h1_prefix_out,
            AutoHostResumeOutcome::MappedSyncedHostSession {
                source_session_id: host_cc_id.into(),
                target_session_id: cc_entry1.cage_session_id.clone(),
                rewritten_args: vec!["--resume".into(), cc_entry1.cage_session_id.clone()],
            }
        );
        // Confirm still exactly 1 Claude file in cage (no duplicate minted!)
        assert_eq!(
            ClaudeCode::list_sessions_in_home(&acct.home_dir.join(".claude"))
                .sessions
                .len(),
            1
        );

        // --- 5. Host update when cage copy is UNMODIFIED refreshes cleanly with 0 duplicates ---
        let updated_host_mtime = SystemTime::now() - Duration::from_secs(120);
        write_host_claude_session(
            &host_home,
            &ws,
            host_cc_id,
            "Initial host prompt",
            "Updated host answer v2",
            updated_host_mtime,
        );
        let r_cc3 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_cc3.imported, 0);
        assert_eq!(r_cc3.refreshed, 1);
        assert_eq!(r_cc3.skipped_diverged, 0);
        assert!(
            !cage_cc_path1.exists(),
            "old unmodified cage file must be removed on refresh"
        );

        let ledger2 = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        let cc_entry2 = ledger2.entries.get(&cc_ledger_key).unwrap();
        assert_ne!(cc_entry2.cage_session_id, cc_entry1.cage_session_id);
        let cage_cc_path2 =
            join_cage_rel_path(&acct.home_dir, &cc_entry2.cage_rel_paths[0]).unwrap();
        assert!(
            fs::read_to_string(&cage_cc_path2)
                .unwrap()
                .contains("Updated host answer v2")
        );
        assert_eq!(
            ClaudeCode::list_sessions_in_home(&acct.home_dir.join(".claude"))
                .sessions
                .len(),
            1,
            "refresh must not leave duplicate Claude files in cage"
        );

        // --- 6. Host update when cage copy WAS MODIFIED inside cage preserves diverged turns ---
        let mut diverged_content = fs::read_to_string(&cage_cc_path2).unwrap();
        diverged_content.push_str(&format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": cc_entry2.cage_session_id,
                "cwd": ws.to_string_lossy(),
                "uuid": "u-berth-turn",
                "timestamp": "2026-12-22T02:00:00.000Z",
                "message": {"role": "user", "content": "PRECIOUS_BERTH_CAGE_TURN"}
            })
        ));
        fs::write(&cage_cc_path2, &diverged_content).unwrap();

        // Now modify host again
        write_host_claude_session(
            &host_home,
            &ws,
            host_cc_id,
            "Initial host prompt",
            "Host answer v3 after divergence",
            SystemTime::now() - Duration::from_secs(60),
        );
        let r_cc4 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_cc4.imported, 0);
        assert_eq!(r_cc4.refreshed, 0);
        assert_eq!(r_cc4.skipped_diverged, 1);
        let kept_raw = fs::read_to_string(&cage_cc_path2).unwrap();
        assert!(
            kept_raw.contains("PRECIOUS_BERTH_CAGE_TURN"),
            "diverged cage turns must NEVER be overwritten"
        );
        assert!(!kept_raw.contains("Host answer v3 after divergence"));
        let ledger3 = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        assert!(ledger3.entries.get(&cc_ledger_key).unwrap().diverged);

        // --- 7. Deleting host original MUST NOT delete the synced cage copy ---
        fs::remove_file(&host_cc_file).unwrap();
        let r_cc5 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_cc5.imported, 0);
        assert!(
            cage_cc_path2.is_file(),
            "cage copy must survive host deletion"
        );
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_host_session_sync_is_serialized_by_cage_flock_without_duplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-concurrent");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 902);

        let mtime = SystemTime::now() - Duration::from_secs(300);
        write_host_claude_session(&host_home, &ws, "conc-cc-1111", "q1", "a1", mtime);
        write_host_claude_session(&host_home, &ws, "conc-cc-2222", "q2", "a2", mtime);

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = std::sync::Arc::clone(&barrier);
            let p = paths.clone();
            let w = ws.clone();
            let a = acct.clone();
            let h = host_home.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                sync_workspace_host_sessions_into_cage(&p, "claude", &w, &w, &a, &h, 30, None)
            }));
        }

        let mut total_imported = 0usize;
        let mut total_skipped_unchanged = 0usize;
        for h in handles {
            let r = h.join().unwrap();
            assert_eq!(r.skipped_errors, 0);
            total_imported += r.imported;
            total_skipped_unchanged += r.skipped_unchanged;
        }
        assert_eq!(
            total_imported, 2,
            "exactly 2 sessions imported across 4 concurrent threads"
        );
        assert_eq!(
            total_skipped_unchanged, 6,
            "remaining 3 threads x 2 sessions skipped unchanged"
        );
        assert_eq!(
            ClaudeCode::list_sessions_in_home(&acct.home_dir.join(".claude"))
                .sessions
                .len(),
            2,
            "flock must prevent duplicate cage transcripts under concurrent launch"
        );
    }

    #[cfg(unix)]
    #[test]
    fn exact_workspace_matching_rejects_case_mismatch_descendants_and_escape_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let client_upper = tmp.path().join("ClientA");
        let client_lower = tmp.path().join("clienta");
        let child_sub = client_upper.join("subdir");
        let other_proj = tmp.path().join("OtherProject");
        let link_out = client_upper.join("escape-link");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&client_upper).unwrap();
        fs::create_dir_all(&client_lower).unwrap();
        fs::create_dir_all(&child_sub).unwrap();
        fs::create_dir_all(&other_proj).unwrap();
        std::os::unix::fs::symlink(&other_proj, &link_out).unwrap();

        let make_row = |ws: String| UnifiedSessionRow {
            session_id: "s1".into(),
            provider: "codex".into(),
            origin: SessionOrigin::Host,
            title: "t".into(),
            custom_name: None,
            workspace: ws,
            workspace_id: None,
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

        let matcher = host_workspace_variants(&client_upper);
        // Exact workspace (and trailing slash) MUST match.
        assert!(host_row_matches_workspace(
            &make_row(client_upper.to_string_lossy().into_owned()),
            &matcher
        ));
        assert!(host_row_matches_workspace(
            &make_row(format!("{}/", client_upper.to_string_lossy())),
            &matcher
        ));
        // Case-mismatched Unix directory MUST NOT match (when FS is case-sensitive).
        if fs::canonicalize(&client_upper).unwrap() != fs::canonicalize(&client_lower).unwrap() {
            assert!(!host_row_matches_workspace(
                &make_row(client_lower.to_string_lossy().into_owned()),
                &matcher
            ));
        }
        // Non-existent case-mismatched lexical path MUST NOT match on Unix.
        let missing_upper = tmp.path().join("NonExistentCase");
        let missing_lower = tmp.path().join("nonexistentcase");
        let missing_matcher = host_workspace_variants(&missing_upper);
        assert!(host_row_matches_workspace(
            &make_row(missing_upper.to_string_lossy().into_owned()),
            &missing_matcher
        ));
        assert!(!host_row_matches_workspace(
            &make_row(missing_lower.to_string_lossy().into_owned()),
            &missing_matcher
        ));
        // Child descendant directory MUST NOT match.
        assert!(!host_row_matches_workspace(
            &make_row(child_sub.to_string_lossy().into_owned()),
            &matcher
        ));
        // Symlink child pointing to another project MUST NOT match.
        assert!(!host_row_matches_workspace(
            &make_row(link_out.to_string_lossy().into_owned()),
            &matcher
        ));

        // End-to-end discovery check via Codex rollouts.
        let t = SystemTime::now() - Duration::from_secs(120);
        write_host_codex_session(
            &host_home,
            "2026/12/20",
            &client_upper,
            "cod-exact",
            "exact",
            false,
            t,
        );
        write_host_codex_session(
            &host_home,
            "2026/12/20",
            &client_lower,
            "cod-lower",
            "lower",
            false,
            t,
        );
        write_host_codex_session(
            &host_home,
            "2026/12/20",
            &child_sub,
            "cod-child",
            "child",
            false,
            t,
        );
        write_host_codex_session(
            &host_home,
            "2026/12/20",
            &link_out,
            "cod-link",
            "link",
            false,
            t,
        );
        let found = discover_host_workspace_sessions(&host_home, "codex", &client_upper, 10);
        let ids: Vec<&str> = found.iter().map(|r| r.session_id.as_str()).collect();
        assert_eq!(ids, vec!["cod-exact"]);
    }

    #[cfg(unix)]
    #[test]
    fn ledger_key_partitions_by_target_workspace_without_collision() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws_host = tmp.path().join("project-dual-target");
        let ws_vm = PathBuf::from("/workspace");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws_host).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 903);

        let sid = "dual-ws-1111-2222-3333-444444444444";
        write_host_claude_session(
            &host_home,
            &ws_host,
            sid,
            "Dual workspace task",
            "Done",
            SystemTime::now() - Duration::from_secs(300),
        );

        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws_host, &ws_host, &acct, &host_home, 30, None,
        );
        let r2 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws_host, &ws_vm, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 1);
        assert_eq!(r2.imported, 1);

        let ledger = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        let k1 = host_sync_ledger_entry_key("claude", &ws_host, sid);
        let k2 = host_sync_ledger_entry_key("claude", &ws_vm, sid);
        assert_ne!(k1, k2);
        let e1 = ledger.entries.get(&k1).unwrap();
        let e2 = ledger.entries.get(&k2).unwrap();
        assert_ne!(e1.cage_session_id, e2.cage_session_id);
        assert_eq!(e1.target_workspace, target_workspace_ledger_key(&ws_host));
        assert_eq!(e2.target_workspace, target_workspace_ledger_key(&ws_vm));
        assert!(cage_files_still_exist(&acct.home_dir, &e1.cage_rel_paths));
        assert!(cage_files_still_exist(&acct.home_dir, &e2.cage_rel_paths));
    }

    #[cfg(unix)]
    #[test]
    fn protected_resume_id_skips_destructive_refresh_for_exact_and_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-protect-resume");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 904);

        let host_id = "prot-host-1111-2222-3333-444444444444";
        write_host_claude_session(
            &host_home,
            &ws,
            host_id,
            "Prompt v1",
            "Answer v1",
            SystemTime::now() - Duration::from_secs(600),
        );
        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 1);
        let key = host_sync_ledger_entry_key("claude", &ws, host_id);
        let c1 = load_host_session_sync_ledger(&acct.root_dir)
            .unwrap()
            .entries
            .get(&key)
            .unwrap()
            .clone();
        let c1_path = join_cage_rel_path(&acct.home_dir, &c1.cage_rel_paths[0]).unwrap();

        // Update host session with v2 content
        write_host_claude_session(
            &host_home,
            &ws,
            host_id,
            "Prompt v1",
            "Answer v2 updated",
            SystemTime::now() - Duration::from_secs(60),
        );

        // 1. Launching with exact `--resume <C1>` must preserve C1 untouched!
        let r_exact = sync_workspace_host_sessions_into_cage(
            &paths,
            "claude",
            &ws,
            &ws,
            &acct,
            &host_home,
            30,
            Some(&c1.cage_session_id),
        );
        assert_eq!(r_exact.refreshed, 0);
        assert_eq!(r_exact.skipped_diverged, 1);
        assert!(c1_path.is_file());
        assert!(fs::read_to_string(&c1_path).unwrap().contains("Answer v1"));

        // 2. Launching with >=8-char prefix of C1 must also preserve C1 untouched!
        let c1_prefix = &c1.cage_session_id[..8];
        let r_prefix = sync_workspace_host_sessions_into_cage(
            &paths,
            "claude",
            &ws,
            &ws,
            &acct,
            &host_home,
            30,
            Some(c1_prefix),
        );
        assert_eq!(r_prefix.refreshed, 0);
        assert_eq!(r_prefix.skipped_diverged, 1);
        assert!(c1_path.is_file());
        assert!(
            !load_host_session_sync_ledger(&acct.root_dir)
                .unwrap()
                .entries
                .get(&key)
                .unwrap()
                .diverged,
            "temporary resume protection must not permanently mark entry diverged"
        );

        // 3. Subsequent launch without `--resume <C1>` cleanly refreshes C1 -> C2!
        let r_normal = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r_normal.refreshed, 1);
        assert!(!c1_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_and_future_version_ledger_fails_closed_without_overwriting() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-corrupt-ledger");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 905);

        write_host_claude_session(
            &host_home,
            &ws,
            "corrupt-host-1111",
            "hello",
            "world",
            SystemTime::now() - Duration::from_secs(300),
        );

        let ledger_path = acct.root_dir.join(HOST_SESSION_SYNC_LEDGER_FILE);

        // 1. Corrupt JSON ledger: must fail soft, increment skipped_errors, and NEVER overwrite!
        let corrupt_bytes = b"{{{corrupt-ledger-do-not-clobber";
        fs::write(&ledger_path, corrupt_bytes).unwrap();
        assert!(load_host_session_sync_ledger(&acct.root_dir).is_err());
        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 0);
        assert_eq!(r1.skipped_errors, 1);
        assert_eq!(fs::read(&ledger_path).unwrap(), corrupt_bytes);

        // 2. Future version ledger: must fail soft, increment skipped_errors, and NEVER overwrite!
        let future_bytes = br#"{"version":99,"entries":{"future":{}}}"#;
        fs::write(&ledger_path, future_bytes).unwrap();
        assert!(load_host_session_sync_ledger(&acct.root_dir).is_err());
        let r2 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r2.imported, 0);
        assert_eq!(r2.skipped_errors, 1);
        assert_eq!(fs::read(&ledger_path).unwrap(), future_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn partial_missing_grok_files_preserve_surviving_history() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-partial-missing");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 906);

        let sid = "grk-partial-1111-2222-3333-444444444444";
        write_host_grok_session(
            &host_home,
            &ws,
            sid,
            "Grok Original",
            "Grok turn 1",
            SystemTime::now() - Duration::from_secs(600),
        );
        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 1);

        let key = host_sync_ledger_entry_key("grok", &ws, sid);
        let entry = load_host_session_sync_ledger(&acct.root_dir)
            .unwrap()
            .entries
            .get(&key)
            .unwrap()
            .clone();
        assert_eq!(entry.cage_rel_paths.len(), 2);
        let summary_rel = entry
            .cage_rel_paths
            .iter()
            .find(|p| p.ends_with("/summary.json"))
            .unwrap();
        let updates_rel = entry
            .cage_rel_paths
            .iter()
            .find(|p| p.ends_with("/updates.jsonl"))
            .unwrap();
        let summary_path = join_cage_rel_path(&acct.home_dir, summary_rel).unwrap();
        let updates_path = join_cage_rel_path(&acct.home_dir, updates_rel).unwrap();

        // Append a surviving turn to updates.jsonl and delete ONLY summary.json!
        let mut surviving = fs::read_to_string(&updates_path).unwrap();
        surviving.push_str("{\"surviving\":\"turn\"}\n");
        fs::write(&updates_path, &surviving).unwrap();
        fs::remove_file(&summary_path).unwrap();

        assert_eq!(
            inspect_cage_files_state(&acct.home_dir, &entry.cage_rel_paths),
            CageFilesState::PartialOrInaccessible
        );

        // Update host Grok session and re-run sync: MUST treat as skipped_diverged and preserve updates.jsonl!
        write_host_grok_session(
            &host_home,
            &ws,
            sid,
            "Grok Host Updated",
            "Grok host turn 2",
            SystemTime::now() - Duration::from_secs(60),
        );
        let r2 = sync_workspace_host_sessions_into_cage(
            &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r2.imported, 0);
        assert_eq!(r2.refreshed, 0);
        assert_eq!(r2.skipped_diverged, 1);
        assert!(updates_path.is_file());
        assert!(
            fs::read_to_string(&updates_path)
                .unwrap()
                .contains("surviving")
        );

        // Removing the remaining tracked file puts state into AllMissing -> clean re-import allowed.
        fs::remove_file(&updates_path).unwrap();
        assert_eq!(
            inspect_cage_files_state(&acct.home_dir, &entry.cage_rel_paths),
            CageFilesState::AllMissing
        );
        let r3 = sync_workspace_host_sessions_into_cage(
            &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r3.imported, 1);
    }

    #[cfg(unix)]
    #[test]
    fn active_sibling_launch_blocks_destructive_refresh_but_allows_new_imports() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-sibling-active");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 907);

        let h1 = "sib-host-1111-aaaa-bbbb-cccccccccccc";
        let h2 = "sib-host-2222-aaaa-bbbb-cccccccccccc";
        write_host_claude_session(
            &host_home,
            &ws,
            h1,
            "Task 1",
            "Answer 1 v1",
            SystemTime::now() - Duration::from_secs(600),
        );
        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 1);
        let key1 = host_sync_ledger_entry_key("claude", &ws, h1);
        let c1 = load_host_session_sync_ledger(&acct.root_dir)
            .unwrap()
            .entries
            .get(&key1)
            .unwrap()
            .clone();
        let c1_path = join_cage_rel_path(&acct.home_dir, &c1.cage_rel_paths[0]).unwrap();

        // Simulate a live sibling launch holding CageActiveLaunchGuard in this cage!
        let sibling_guard =
            crate::rebind_continue::CageActiveLaunchGuard::acquire(&acct.root_dir, "claude")
                .unwrap();
        assert!(crate::rebind_continue::has_any_active_launch(
            &acct.root_dir
        ));

        // Update H1 on host AND create brand-new H2 on host.
        write_host_claude_session(
            &host_home,
            &ws,
            h1,
            "Task 1",
            "Answer 1 v2",
            SystemTime::now() - Duration::from_secs(120),
        );
        write_host_claude_session(
            &host_home,
            &ws,
            h2,
            "Task 2 brand new",
            "Answer 2",
            SystemTime::now() - Duration::from_secs(60),
        );

        let r2 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(
            r2.imported, 1,
            "brand-new host session H2 should still import"
        );
        assert_eq!(
            r2.refreshed, 0,
            "existing H1 must NOT be destructively refreshed while sibling active"
        );
        assert_eq!(r2.skipped_diverged, 1);
        assert!(
            c1_path.is_file(),
            "old C1 file must remain intact while sibling active"
        );
        assert!(
            fs::read_to_string(&c1_path)
                .unwrap()
                .contains("Answer 1 v1")
        );

        // Once sibling exits, refresh succeeds cleanly!
        drop(sibling_guard);
        assert!(!crate::rebind_continue::has_any_active_launch(
            &acct.root_dir
        ));
        let r3 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r3.refreshed, 1);
        assert!(!c1_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn pre_unlink_reverify_preserves_cage_copy_modified_during_refresh_window() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-pre-unlink-race");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 908);

        let host_id = "race-host-1111-2222-3333-444444444444";
        write_host_claude_session(
            &host_home,
            &ws,
            host_id,
            "Race prompt",
            "Host v1",
            SystemTime::now() - Duration::from_secs(600),
        );
        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 1);

        let key = host_sync_ledger_entry_key("claude", &ws, host_id);
        let c1 = load_host_session_sync_ledger(&acct.root_dir)
            .unwrap()
            .entries
            .get(&key)
            .unwrap()
            .clone();
        let c1_path = join_cage_rel_path(&acct.home_dir, &c1.cage_rel_paths[0]).unwrap();

        // Host gets v2 update
        write_host_claude_session(
            &host_home,
            &ws,
            host_id,
            "Race prompt",
            "Host v2",
            SystemTime::now() - Duration::from_secs(60),
        );

        // Simulate concurrent user edit arriving in the tiny window right before unlink!
        let cage_home_for_hook = acct.home_dir.clone();
        let ws_for_hook = ws.clone();
        let c1_id_for_hook = c1.cage_session_id.clone();
        let mut hook = |old_rels: &[String]| {
            let p = join_cage_rel_path(&cage_home_for_hook, &old_rels[0]).unwrap();
            let mut raw = fs::read_to_string(&p).unwrap();
            raw.push_str(&format!(
                "{}\n",
                serde_json::json!({
                    "type": "user",
                    "sessionId": c1_id_for_hook,
                    "cwd": ws_for_hook.to_string_lossy(),
                    "uuid": "u-mid-refresh-turn",
                    "timestamp": "2026-12-22T03:00:00.000Z",
                    "message": {"role": "user", "content": "MID_WINDOW_PRECIOUS_TURN"}
                })
            ));
            fs::write(&p, raw).unwrap();
        };

        let r2 = sync_workspace_host_sessions_into_cage_impl(
            &paths,
            "claude",
            &ws,
            &ws,
            &acct,
            &host_home,
            30,
            None,
            Some(&mut hook),
        );
        assert_eq!(r2.refreshed, 0);
        assert_eq!(r2.skipped_diverged, 1);
        assert!(
            c1_path.is_file(),
            "modified old cage file must NOT be unlinked"
        );
        assert!(
            fs::read_to_string(&c1_path)
                .unwrap()
                .contains("MID_WINDOW_PRECIOUS_TURN")
        );
        // Replacement file must have been cleaned up (only 1 Claude file in cage!)
        assert_eq!(
            ClaudeCode::list_sessions_in_home(&acct.home_dir.join(".claude"))
                .sessions
                .len(),
            1
        );
        // Ledger must be restored to C1 with `diverged: true`!
        let ledger_after = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        let e_after = ledger_after.entries.get(&key).unwrap();
        assert_eq!(e_after.cage_session_id, c1.cage_session_id);
        assert!(e_after.diverged);
    }

    #[cfg(unix)]
    #[test]
    fn h1_prefix_collision_between_synced_and_unsynced_host_returns_ambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws_synced = tmp.path().join("ws-synced");
        let ws_unsynced = tmp.path().join("ws-unsynced");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws_synced).unwrap();
        fs::create_dir_all(&ws_unsynced).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 909);

        let synced_id = "deadbeef-1111-2222-3333-444444444444";
        let unsynced_id = "deadbeef-9999-2222-3333-444444444444";
        let mtime = SystemTime::now() - Duration::from_secs(300);
        write_host_claude_session(&host_home, &ws_synced, synced_id, "s1", "a1", mtime);
        write_host_claude_session(&host_home, &ws_unsynced, unsynced_id, "s2", "a2", mtime);

        // Sync ONLY ws_synced into the cage (so synced_id is in ledger, unsynced_id is ONLY on host)
        let r = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws_synced, &ws_synced, &acct, &host_home, 30, None,
        );
        assert_eq!(r.imported, 1);

        // Prefix `deadbeef` collides across 1 synced + 1 unsynced host session -> MUST return Ambiguous!
        let prefix_args = vec!["--resume".into(), "deadbeef".into()];
        assert_eq!(
            auto_import_host_resume_if_needed(
                &paths,
                "claude",
                &prefix_args,
                &ws_synced,
                &acct,
                &host_home,
            ),
            AutoHostResumeOutcome::Ambiguous {
                requested_id: "deadbeef".into(),
                match_count: 2,
            }
        );

        // Exact ID of synced_id still resolves in O(1) directly from ledger!
        let exact_args = vec!["--resume".into(), synced_id.into()];
        let exact_out = auto_import_host_resume_if_needed(
            &paths,
            "claude",
            &exact_args,
            &ws_synced,
            &acct,
            &host_home,
        );
        assert!(matches!(
            exact_out,
            AutoHostResumeOutcome::MappedSyncedHostSession { ref source_session_id, .. }
                if source_session_id == synced_id
        ));
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_h1_explicit_resumes_deduplicate_under_sync_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("ws-h1-concurrent");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 910);

        let host_id = "cafe1234-5555-6666-7777-888888888888";
        write_host_claude_session(
            &host_home,
            &ws,
            host_id,
            "Concurrent H1 prompt",
            "Concurrent H1 answer",
            SystemTime::now() - Duration::from_secs(300),
        );

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = std::sync::Arc::clone(&barrier);
            let p = paths.clone();
            let w = ws.clone();
            let a = acct.clone();
            let h = host_home.clone();
            let args = vec!["--resume".to_string(), host_id.to_string()];
            handles.push(std::thread::spawn(move || {
                b.wait();
                auto_import_host_resume_if_needed(&p, "claude", &args, &w, &a, &h)
            }));
        }

        let mut imported_count = 0usize;
        let mut mapped_count = 0usize;
        let mut resolved_ids = std::collections::BTreeSet::new();
        for h in handles {
            match h.join().unwrap() {
                AutoHostResumeOutcome::Imported {
                    target_session_id, ..
                } => {
                    imported_count += 1;
                    resolved_ids.insert(target_session_id);
                }
                AutoHostResumeOutcome::MappedSyncedHostSession {
                    target_session_id, ..
                } => {
                    mapped_count += 1;
                    resolved_ids.insert(target_session_id);
                }
                other => panic!("unexpected concurrent H1 outcome: {other:?}"),
            }
        }
        assert_eq!(
            imported_count, 1,
            "exactly 1 thread should materialize the session"
        );
        assert_eq!(
            mapped_count, 3,
            "other 3 threads should reuse the synced cage session"
        );
        assert_eq!(
            resolved_ids.len(),
            1,
            "all threads must resolve to the exact same cage_session_id"
        );
        assert_eq!(
            ClaudeCode::list_sessions_in_home(&acct.home_dir.join(".claude"))
                .sessions
                .len(),
            1,
            "concurrent H1 resumes must create strictly ONE cage copy"
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlapping_launch_409_rebind_ignores_untouched_synced_session_with_newer_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("ws-overlap-409");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 911);

        // Launch A started at T0 = now - 60s.
        let launch_a_started_at = SystemTime::now() - Duration::from_secs(60);

        // Launch B arrives 60s later and syncs brand-new host sessions (mtime clamped to ~now - 5s = T0 + 55s!).
        let now = SystemTime::now();
        write_host_claude_session(&host_home, &ws, "ovl-cc-1111", "q", "a", now);
        write_host_codex_session(
            &host_home,
            "2026/12/22",
            &ws,
            "ovl-cod-1111",
            "q",
            false,
            now,
        );
        write_host_grok_session(&host_home, &ws, "ovl-grk-1111", "Title", "q", now);

        assert_eq!(
            sync_workspace_host_sessions_into_cage(
                &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
            )
            .imported,
            1
        );
        assert_eq!(
            sync_workspace_host_sessions_into_cage(
                &paths, "codex", &ws, &ws, &acct, &host_home, 30, None,
            )
            .imported,
            1
        );
        assert_eq!(
            sync_workspace_host_sessions_into_cage(
                &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
            )
            .imported,
            1
        );

        // Also seed a synced Antigravity transcript with mtime ~T0 + 55s in the ledger.
        let agy_sid = "ovl-agy-1111-2222-3333-444444444444";
        let agy_rel = format!(
            ".gemini/antigravity-cli/brain/{agy_sid}/.system_generated/logs/transcript.jsonl"
        );
        let agy_abs = join_cage_rel_path(&acct.home_dir, &agy_rel).unwrap();
        fs::create_dir_all(agy_abs.parent().unwrap()).unwrap();
        fs::write(
            &agy_abs,
            format!(
                "{}\n",
                serde_json::json!({"source": "USER_EXPLICIT", "content": "hello agy"})
            ),
        )
        .unwrap();
        let (agy_rels, agy_stats) =
            clamp_written_cage_files(&acct.home_dir, std::slice::from_ref(&agy_abs), now).unwrap();
        let mut ledger = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        ledger.entries.insert(
            host_sync_ledger_entry_key("agy", &ws, "host-agy-1111"),
            SyncedHostSessionEntry {
                agent: "agy".into(),
                target_workspace: target_workspace_ledger_key(&ws),
                host_session_id: "host-agy-1111".into(),
                host_source_path: String::new(),
                host_mtime_secs: 0,
                host_mtime_nanos: 0,
                host_size: 10,
                host_aux_mtime_secs: None,
                host_aux_mtime_nanos: None,
                host_aux_size: None,
                cage_session_id: agy_sid.into(),
                cage_rel_paths: agy_rels,
                cage_written_stats: agy_stats,
                diverged: false,
                sanitizer_rev: HOST_SESSION_SYNC_SANITIZER_REV,
            },
        );
        save_host_session_sync_ledger(&acct.root_dir, &ledger).unwrap();

        // Confirm synced Claude file mtime really IS > launch_a_started_at (~T0 + 55s)!
        let cc_key = host_sync_ledger_entry_key("claude", &ws, "ovl-cc-1111");
        let cc_entry = ledger.entries.get(&cc_key).unwrap();
        let cc_abs = join_cage_rel_path(&acct.home_dir, &cc_entry.cage_rel_paths[0]).unwrap();
        assert!(fs::metadata(&cc_abs).unwrap().modified().unwrap() > launch_a_started_at);
        assert!(is_untouched_synced_host_file(
            &acct.root_dir,
            &acct.home_dir,
            &cc_abs
        ));

        // Launch A's 409 rebind inspection MUST ignore ALL untouched synced files across all 4 agents!
        let empty_codex_goals = crate::rebind_continue::PreLaunchCodexGoals::known_empty();
        for agent in ["claude", "codex", "grok", "agy"] {
            let detected = crate::rebind_continue::inspect_cage_session(
                agent,
                &acct.home_dir,
                &ws,
                Some(launch_a_started_at),
                &empty_codex_goals,
            );
            assert_eq!(
                detected.session_id, None,
                "Launch A (T0) must ignore untouched Launch B synced {agent} file at T0+55s (got {detected:?})"
            );
            assert_eq!(
                detected.state,
                crate::rebind_continue::SessionInterruptState::Turn1Unpersisted
            );
        }

        // Once Launch A actually appends a turn to the Claude file, rebind inspection MUST detect it!
        let mut touched = fs::read_to_string(&cc_abs).unwrap();
        touched.push_str(&format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": cc_entry.cage_session_id,
                "cwd": ws.to_string_lossy(),
                "uuid": "u-live-turn",
                "timestamp": "2026-12-22T03:05:00.000Z",
                "message": {"role": "user", "content": "Live Launch A turn"}
            })
        ));
        fs::write(&cc_abs, touched).unwrap();
        assert!(!is_untouched_synced_host_file(
            &acct.root_dir,
            &acct.home_dir,
            &cc_abs
        ));
        let detected_live = crate::rebind_continue::inspect_cage_session(
            "claude",
            &acct.home_dir,
            &ws,
            Some(launch_a_started_at),
            &empty_codex_goals,
        );
        assert_eq!(
            detected_live.session_id.as_deref(),
            Some(cc_entry.cage_session_id.as_str())
        );
    }

    #[test]
    fn codex_host_discovery_picks_older_date_dir_rollout_with_newer_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let ws = tmp.path().join("ws-codex-mtime");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let t_older = SystemTime::now() - Duration::from_secs(7200);
        let t_newer = SystemTime::now() - Duration::from_secs(60);

        write_host_codex_session(
            &host_home,
            "2026/12/20",
            &ws,
            "cod-newer-dir-older-mtime",
            "older activity",
            false,
            t_older,
        );
        write_host_codex_session(
            &host_home,
            "2026/01/01",
            &ws,
            "cod-older-dir-resumed-today",
            "resumed today",
            false,
            t_newer,
        );

        let top1 = discover_host_workspace_sessions(&host_home, "codex", &ws, 1);
        assert_eq!(top1.len(), 1);
        assert_eq!(top1[0].session_id, "cod-older-dir-resumed-today");
    }

    #[cfg(unix)]
    #[test]
    fn grok_summary_json_update_triggers_clean_refresh() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("ws-grok-summary");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 912);

        let sid = "grk-sum-1111-2222-3333-444444444444";
        let updates_path = write_host_grok_session(
            &host_home,
            &ws,
            sid,
            "Initial Grok Title",
            "hello grok",
            SystemTime::now() - Duration::from_secs(600),
        );
        let summary_path = updates_path.parent().unwrap().join("summary.json");

        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(r1.imported, 1);

        // Modify ONLY summary.json (leaving updates.jsonl untouched!).
        let mut summary: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&summary_path).unwrap()).unwrap();
        summary["generated_title"] = serde_json::json!("Renamed Grok Title");
        summary["session_summary"] = serde_json::json!("Renamed Grok Title");
        fs::write(&summary_path, serde_json::to_vec_pretty(&summary).unwrap()).unwrap();

        let r2 = sync_workspace_host_sessions_into_cage(
            &paths, "grok", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(
            r2.refreshed, 1,
            "summary.json update must trigger clean Grok refresh"
        );
        assert_eq!(r2.skipped_unchanged, 0);

        let mut cage_rows = Vec::new();
        collect_grok_sessions(
            &acct.home_dir.join(".grok/sessions"),
            &SessionOrigin::Cage(acct.account_key.clone()),
            Some(&acct.home_dir),
            &std::collections::HashMap::new(),
            &SessionLabelsStore::default(),
            &mut cage_rows,
        );
        assert_eq!(cage_rows.len(), 1);
        assert_eq!(cage_rows[0].title, "Renamed Grok Title");
    }

    #[cfg(unix)]
    #[test]
    fn delete_cage_rel_files_best_effort_removes_all_and_agy_sidecars_and_empty_dir_rejects_symlink()
     {
        let tmp = tempfile::tempdir().unwrap();
        let cage_home = tmp.path().join("cage-home");
        let conv_dir = cage_home.join(".gemini/antigravity-cli/conversations");
        let logs_dir =
            cage_home.join(".gemini/antigravity-cli/brain/agy-clean-1/.system_generated/logs");
        fs::create_dir_all(&conv_dir).unwrap();
        fs::create_dir_all(&logs_dir).unwrap();

        let db = conv_dir.join("agy-clean-1.db");
        let wal = conv_dir.join("agy-clean-1.db-wal");
        let shm = conv_dir.join("agy-clean-1.db-shm");
        let tr = logs_dir.join("transcript.jsonl");
        fs::write(&db, b"db").unwrap();
        fs::write(&wal, b"wal").unwrap();
        fs::write(&shm, b"shm").unwrap();
        fs::write(&tr, b"{}\n").unwrap();

        // Include an invalid rel path first: deletion MUST continue and remove every valid file + sidecars + empty dirs!
        let rels = vec![
            "../invalid-escape".to_string(),
            ".gemini/antigravity-cli/conversations/agy-clean-1.db".to_string(),
            ".gemini/antigravity-cli/brain/agy-clean-1/.system_generated/logs/transcript.jsonl"
                .to_string(),
        ];
        let res = delete_cage_rel_files(&cage_home, &rels, "agy");
        assert!(
            res.is_err(),
            "error from invalid rel path must still be reported"
        );
        assert!(!db.exists());
        assert!(!wal.exists(), "Antigravity .db-wal sidecar must be removed");
        assert!(!shm.exists(), "Antigravity .db-shm sidecar must be removed");
        assert!(!tr.exists());
        assert!(
            !cage_home
                .join(".gemini/antigravity-cli/brain/agy-clean-1")
                .exists(),
            "empty per-session Agy brain directory should be pruned"
        );

        // Verify `remove_empty_dir_under_cage_dir` returns Err on unexpected symlink parent!
        let outside = tmp.path().join("outside-dir");
        fs::create_dir_all(&outside).unwrap();
        let link_parent = cage_home.join("symlink-parent");
        std::os::unix::fs::symlink(&outside, &link_parent).unwrap();
        assert!(
            crate::cage_fs::remove_empty_dir_under_cage_dir(
                &cage_home,
                &["symlink-parent"],
                "child",
            )
            .is_err(),
            "remove_empty_dir_under_cage_dir must reject symlink parent instead of returning Ok(())"
        );
    }

    #[test]
    fn unicode_session_ids_slice_safely_without_panic() {
        let tmp = tempfile::tempdir().unwrap();
        // Byte 12 falls directly inside the 2-byte UTF-8 sequence for `'é'`!
        let unicode_sid = "12345678901é";
        assert_eq!(unicode_sid.len(), 13);
        assert!(!unicode_sid.is_char_boundary(12));

        // 1. Grok (`inspect_grok_session_dir`) without summary.json (triggers fallback title)
        let grok_group = tmp.path().join("grok-sessions").join("%2Ftmp%2Fws");
        let grok_sdir = grok_group.join(unicode_sid);
        fs::create_dir_all(&grok_sdir).unwrap();
        fs::write(grok_sdir.join("updates.jsonl"), b"{}\n").unwrap();
        let grok_row =
            inspect_grok_session_dir(&grok_group, &grok_sdir, &SessionOrigin::Host, None, true)
                .unwrap();
        assert_eq!(grok_row.title, format!("grok/{unicode_sid}"));

        // 2. Codex (`quick_inspect_host_codex_rollout`) with no user_message title (triggers fallback title)
        let codex_file = tmp.path().join("rollout-unicode.jsonl");
        fs::write(
            &codex_file,
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "session_meta",
                    "payload": {"id": unicode_sid, "cwd": "/tmp/ws"}
                })
            ),
        )
        .unwrap();
        let codex_row =
            quick_inspect_host_codex_rollout(&codex_file, &std::collections::HashMap::new())
                .unwrap();
        assert_eq!(codex_row.title, format!("codex/{unicode_sid}"));

        // 3. Antigravity (`collect_agy_sessions`) — both brain transcript and DB-only conversation!
        let agy_dir = tmp.path().join("antigravity-cli");
        let brain_logs = agy_dir
            .join("brain")
            .join(unicode_sid)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&brain_logs).unwrap();
        fs::write(
            brain_logs.join("transcript.jsonl"),
            format!("{}\n", serde_json::json!({"cwd": "/tmp/ws"})),
        )
        .unwrap();
        let unicode_db_sid = "abcdefghijké";
        let conv_dir = agy_dir.join("conversations");
        fs::create_dir_all(&conv_dir).unwrap();
        fs::write(conv_dir.join(format!("{unicode_db_sid}.db")), b"sqlite").unwrap();

        let mut agy_rows = Vec::new();
        collect_agy_sessions(
            &agy_dir,
            &SessionOrigin::Host,
            None,
            &std::collections::HashMap::new(),
            &SessionLabelsStore::default(),
            &mut agy_rows,
        );
        assert_eq!(agy_rows.len(), 2);
        assert!(
            agy_rows
                .iter()
                .any(|r| r.title == format!("agy/{unicode_sid}"))
        );
        assert!(
            agy_rows
                .iter()
                .any(|r| r.title == format!("agy/{unicode_db_sid}"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn sanitizer_rev_upgrade_refreshes_unmodified_v730_entry_and_protects_diverged() {
        let tmp = tempfile::tempdir().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let cfg_file = tmp.path().join("config/berth.json");
        let ws = tmp.path().join("project-rev-upgrade");
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let paths = BerthPaths::new(cfg_file, state_dir.clone());
        let acct = make_test_cage(&state_dir, 913);

        let host_mtime = SystemTime::now() - Duration::from_secs(600);
        let write_compacted_host_claude = |sid: &str, title: &str| -> PathBuf {
            let dir = host_home
                .join(".claude")
                .join("projects")
                .join(project_dir_key(&ws));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("{sid}.jsonl"));
            let lines = [
                serde_json::json!({
                    "type": "user",
                    "sessionId": sid,
                    "cwd": ws.to_string_lossy(),
                    "uuid": "u-pre-1",
                    "isSidechain": false,
                    "timestamp": "2026-12-20T01:00:00.000Z",
                    "message": {"role": "user", "content": "PRE_COMPACT_BLOATED_EPOCH_ONE_PROMPT"}
                }),
                serde_json::json!({
                    "type": "assistant",
                    "sessionId": sid,
                    "cwd": ws.to_string_lossy(),
                    "uuid": "a-pre-1",
                    "isSidechain": false,
                    "timestamp": "2026-12-20T01:01:00.000Z",
                    "message": {"role": "assistant", "model": "claude-opus-4-6", "content": [{"type": "text", "text": "PRE_COMPACT_BLOATED_EPOCH_ONE_REPLY"}]}
                }),
                serde_json::json!({
                    "type": "ai-title",
                    "sessionId": sid,
                    "aiTitle": title
                }),
                serde_json::json!({
                    "type": "system",
                    "subtype": "compact_boundary",
                    "sessionId": sid,
                    "uuid": "cb-1",
                    "parentUuid": serde_json::Value::Null,
                    "logicalParentUuid": "a-pre-1",
                    "timestamp": "2026-12-20T02:00:00.000Z",
                    "compactMetadata": {"trigger": "auto", "preservedMessages": {"anchorUuid": "sum-1", "uuids": [], "allUuids": []}}
                }),
                serde_json::json!({
                    "type": "user",
                    "sessionId": sid,
                    "cwd": ws.to_string_lossy(),
                    "uuid": "sum-1",
                    "parentUuid": "cb-1",
                    "isSidechain": false,
                    "isCompactSummary": true,
                    "timestamp": "2026-12-20T02:00:05.000Z",
                    "message": {"role": "user", "content": "This session is being continued from a previous conversation."}
                }),
                serde_json::json!({
                    "type": "user",
                    "sessionId": sid,
                    "cwd": ws.to_string_lossy(),
                    "uuid": "u-post-1",
                    "isSidechain": false,
                    "timestamp": "2026-12-20T02:01:00.000Z",
                    "message": {"role": "user", "content": "POST_COMPACT_LIVE_TURN"}
                }),
                serde_json::json!({
                    "type": "assistant",
                    "sessionId": sid,
                    "cwd": ws.to_string_lossy(),
                    "uuid": "a-post-1",
                    "isSidechain": false,
                    "timestamp": "2026-12-20T02:02:00.000Z",
                    "message": {"role": "assistant", "model": "claude-opus-4-6", "content": [{"type": "text", "text": "POST_COMPACT_LIVE_ANSWER"}]}
                }),
            ];
            let body = lines
                .iter()
                .map(|v| serde_json::to_string(v).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            fs::write(&path, body).unwrap();
            let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.set_modified(host_mtime).unwrap();
            path
        };

        let host_unmod_id = "v730-unmod-1111-2222-3333-444444444444";
        let host_div_id = "v730-diver-1111-2222-3333-444444444444";
        let host_unmod_path = write_compacted_host_claude(host_unmod_id, "Clean Refresh Title");
        let host_div_path = write_compacted_host_claude(host_div_id, "Diverged Title");

        // Plant simulated v7.3.0 bloated cage files (with pre-compaction content) and a v7.3.0
        // ledger JSON that omits `sanitizer_rev` (so serde deserializes `sanitizer_rev == 0`).
        let cage_proj_dir = acct
            .home_dir
            .join(".claude")
            .join("projects")
            .join(project_dir_key(&ws));
        fs::create_dir_all(&cage_proj_dir).unwrap();

        let old_unmod_cage_id = "old-bloated-unmod-cage-id";
        let old_unmod_cage_path = cage_proj_dir.join(format!("{old_unmod_cage_id}.jsonl"));
        let bloated_stub = format!(
            "{}\n{}\n",
            serde_json::json!({"type": "user", "sessionId": old_unmod_cage_id, "cwd": ws.to_string_lossy(), "uuid": "x1", "message": {"role": "user", "content": "PRE_COMPACT_BLOATED_EPOCH_ONE_PROMPT"}}),
            serde_json::json!({"type": "assistant", "sessionId": old_unmod_cage_id, "cwd": ws.to_string_lossy(), "uuid": "x2", "message": {"role": "assistant", "content": [{"type": "text", "text": "PRE_COMPACT_BLOATED_EPOCH_ONE_REPLY"}]}}),
        );
        fs::write(&old_unmod_cage_path, &bloated_stub).unwrap();
        let (unmod_rels, unmod_stats) = clamp_written_cage_files(
            &acct.home_dir,
            std::slice::from_ref(&old_unmod_cage_path),
            host_mtime,
        )
        .unwrap();

        let old_div_cage_id = "old-bloated-diver-cage-id";
        let old_div_cage_path = cage_proj_dir.join(format!("{old_div_cage_id}.jsonl"));
        fs::write(&old_div_cage_path, &bloated_stub).unwrap();
        let (div_rels, div_stats) = clamp_written_cage_files(
            &acct.home_dir,
            std::slice::from_ref(&old_div_cage_path),
            host_mtime,
        )
        .unwrap();

        // Simulate user adding a precious turn to the diverged cage copy AFTER v7.3.0 sync.
        let mut div_raw = fs::read_to_string(&old_div_cage_path).unwrap();
        div_raw.push_str(&format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": old_div_cage_id,
                "cwd": ws.to_string_lossy(),
                "uuid": "u-precious",
                "message": {"role": "user", "content": "PRECIOUS_V730_DIVERGED_TURN"}
            })
        ));
        fs::write(&old_div_cage_path, &div_raw).unwrap();

        let (_, unmod_secs, unmod_nanos, unmod_size) = host_file_stat(&host_unmod_path).unwrap();
        let (_, div_secs, div_nanos, div_size) = host_file_stat(&host_div_path).unwrap();
        let key_unmod = host_sync_ledger_entry_key("claude", &ws, host_unmod_id);
        let key_div = host_sync_ledger_entry_key("claude", &ws, host_div_id);
        let ws_key = target_workspace_ledger_key(&ws);

        // Write raw v7.3.0 JSON without `sanitizer_rev` field to verify serde default == 0.
        let v730_ledger_json = serde_json::json!({
            "version": 1,
            "entries": {
                key_unmod.clone(): {
                    "agent": "claude",
                    "target_workspace": ws_key,
                    "host_session_id": host_unmod_id,
                    "host_source_path": host_unmod_path.to_string_lossy(),
                    "host_mtime_secs": unmod_secs,
                    "host_mtime_nanos": unmod_nanos,
                    "host_size": unmod_size,
                    "cage_session_id": old_unmod_cage_id,
                    "cage_rel_paths": unmod_rels,
                    "cage_written_stats": unmod_stats,
                    "diverged": false
                },
                key_div.clone(): {
                    "agent": "claude",
                    "target_workspace": ws_key,
                    "host_session_id": host_div_id,
                    "host_source_path": host_div_path.to_string_lossy(),
                    "host_mtime_secs": div_secs,
                    "host_mtime_nanos": div_nanos,
                    "host_size": div_size,
                    "cage_session_id": old_div_cage_id,
                    "cage_rel_paths": div_rels,
                    "cage_written_stats": div_stats,
                    "diverged": false
                }
            }
        });
        fs::write(
            acct.root_dir.join(HOST_SESSION_SYNC_LEDGER_FILE),
            serde_json::to_vec_pretty(&v730_ledger_json).unwrap(),
        )
        .unwrap();

        let loaded_v730 = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        assert_eq!(loaded_v730.entries[&key_unmod].sanitizer_rev, 0);
        assert_eq!(loaded_v730.entries[&key_div].sanitizer_rev, 0);

        // First v7.4.0 sync WITHOUT touching host files:
        // - Unmodified v7.3.0 entry auto-heals to lean post-compaction v7.4.0 copy!
        // - Diverged v7.3.0 entry is preserved untouched!
        let r1 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(
            r1,
            HostSessionSyncReport {
                imported: 0,
                refreshed: 1,
                skipped_unchanged: 0,
                skipped_diverged: 1,
                skipped_errors: 0,
            }
        );

        assert!(
            !old_unmod_cage_path.exists(),
            "old bloated v7.3.0 cage copy must be replaced on sanitizer_rev refresh"
        );
        let ledger_after = load_host_session_sync_ledger(&acct.root_dir).unwrap();
        let refreshed_entry = &ledger_after.entries[&key_unmod];
        assert_eq!(
            refreshed_entry.sanitizer_rev,
            HOST_SESSION_SYNC_SANITIZER_REV
        );
        assert_ne!(refreshed_entry.cage_session_id, old_unmod_cage_id);
        let new_unmod_path =
            join_cage_rel_path(&acct.home_dir, &refreshed_entry.cage_rel_paths[0]).unwrap();
        let new_raw = fs::read_to_string(&new_unmod_path).unwrap();
        assert!(
            !new_raw.contains("PRE_COMPACT_BLOATED_EPOCH_ONE"),
            "healed v7.4.0 cage copy must drop pre-compaction epochs"
        );
        assert!(new_raw.contains("POST_COMPACT_LIVE_TURN"));
        assert!(new_raw.contains("POST_COMPACT_LIVE_ANSWER"));
        assert!(new_raw.contains("Clean Refresh Title"));

        // Diverged entry must remain untouched and marked diverged.
        assert!(old_div_cage_path.is_file());
        assert!(
            fs::read_to_string(&old_div_cage_path)
                .unwrap()
                .contains("PRECIOUS_V730_DIVERGED_TURN")
        );
        assert!(ledger_after.entries[&key_div].diverged);

        // Second v7.4.0 sync sees sanitizer_rev == 2 and skips unchanged cleanly.
        let r2 = sync_workspace_host_sessions_into_cage(
            &paths, "claude", &ws, &ws, &acct, &host_home, 30, None,
        );
        assert_eq!(
            r2,
            HostSessionSyncReport {
                imported: 0,
                refreshed: 0,
                skipped_unchanged: 1,
                skipped_diverged: 1,
                skipped_errors: 0,
            }
        );
    }

    #[test]
    fn session_hub_discovers_microvm_sessions_mirror_without_booting_vm() {
        use crate::vm::{MirrorArtifactKind, MirrorChunk, SessionMirror};

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let paths = BerthPaths::new(tmp.path().join("config/berth.json"), state_dir.clone());
        let mut mirror = SessionMirror::new(&state_dir, "acct-vm2").unwrap();

        // 1. Mirrored Claude JSONL transcript
        let claude_sid = "vm2-claude-sess-0001";
        let claude_bytes = format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": claude_sid,
                "cwd": "/workspace",
                "gitBranch": "main",
                "uuid": "u1",
                "message": {"role": "user", "content": "Review Micro-VM v2 architecture"}
            }),
            serde_json::json!({
                "type": "assistant",
                "sessionId": claude_sid,
                "cwd": "/workspace",
                "uuid": "a1",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "Looks solid."}]}
            })
        );
        mirror
            .apply_chunk(&MirrorChunk::from_raw_bytes(
                "acct-vm2",
                "claude",
                MirrorArtifactKind::JsonlRecord,
                format!("-workspace/{claude_sid}.jsonl"),
                1,
                0,
                None,
                claude_bytes.as_bytes(),
                true,
            ))
            .unwrap();

        // 2. Mirrored Codex rollout JSONL
        let codex_sid = "vm2-codex-sess-0002";
        let codex_bytes = format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "session_meta",
                "payload": {"id": codex_sid, "cwd": "/workspace", "git": {"branch": "feat/vm-v2"}}
            }),
            serde_json::json!({
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "Audit HCS backend"}
            })
        );
        mirror
            .apply_chunk(&MirrorChunk::from_raw_bytes(
                "acct-vm2",
                "codex",
                MirrorArtifactKind::JsonlRecord,
                format!("2026/12/23/rollout-2026-12-23T12-00-00-{codex_sid}.jsonl"),
                1,
                0,
                None,
                codex_bytes.as_bytes(),
                true,
            ))
            .unwrap();

        // 3. Mirrored Grok session (`updates.jsonl` + `summary.json`)
        let grok_sid = "vm2-grok-sess-0003";
        mirror
            .apply_chunk(&MirrorChunk::from_raw_bytes(
                "acct-vm2",
                "grok",
                MirrorArtifactKind::JsonlRecord,
                format!("%2Fworkspace/{grok_sid}/updates.jsonl"),
                1,
                0,
                None,
                b"{\"type\":\"message\"}\n",
                true,
            ))
            .unwrap();
        let grok_summary = serde_json::json!({
            "generated_title": "Mirrored Grok Task",
            "cwd": "/workspace",
            "num_chat_messages": 4
        })
        .to_string();
        mirror
            .apply_chunk(&MirrorChunk::from_raw_bytes(
                "acct-vm2",
                "grok",
                MirrorArtifactKind::Metadata,
                format!("%2Fworkspace/{grok_sid}/summary.json"),
                1,
                0,
                Some(grok_summary.len() as u64),
                grok_summary.as_bytes(),
                true,
            ))
            .unwrap();

        // 4. Mirrored Antigravity transcript (`brain/<sid>/.system_generated/logs/transcript.jsonl`)
        let agy_sid = "vm2-agy-sess-0004";
        let agy_transcript = format!(
            "{}\n",
            serde_json::json!({
                "source": "USER_EXPLICIT",
                "cwd": "/workspace",
                "content": "<USER_REQUEST>Build Wave 3A CLI integration</USER_REQUEST>"
            })
        );
        mirror
            .apply_chunk(&MirrorChunk::from_raw_bytes(
                "acct-vm2",
                "agy",
                MirrorArtifactKind::JsonlRecord,
                format!("brain/{agy_sid}/.system_generated/logs/transcript.jsonl"),
                1,
                0,
                None,
                agy_transcript.as_bytes(),
                true,
            ))
            .unwrap();

        // Plant a symlinked file inside sessions-mirror/claude to confirm symlink refusal!
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside-secret.jsonl");
            fs::write(
                &outside,
                serde_json::json!({
                    "type": "user",
                    "sessionId": "symlink-escape-sess",
                    "cwd": "/workspace",
                    "message": {"role": "user", "content": "MUST NEVER BE DISCOVERED"}
                })
                .to_string()
                    + "\n",
            )
            .unwrap();
            let link_path = mirror
                .mirror_root()
                .join("claude")
                .join("-workspace")
                .join("symlink-escape-sess.jsonl");
            std::os::unix::fs::symlink(&outside, &link_path).unwrap();
        }

        let res = discover_unified_sessions(&paths, false, None);
        let mirror_rows: Vec<&UnifiedSessionRow> = res
            .rows
            .iter()
            .filter(|r| r.origin == SessionOrigin::Cage("acct-vm2/vm-mirror".to_string()))
            .collect();
        assert_eq!(
            mirror_rows.len(),
            4,
            "all 4 mirrored providers must be discovered (got {mirror_rows:?})"
        );
        assert!(
            !mirror_rows
                .iter()
                .any(|r| r.session_id == "symlink-escape-sess"),
            "symlinked files inside sessions-mirror must be refused"
        );

        let cc = mirror_rows
            .iter()
            .find(|r| r.session_id == claude_sid)
            .expect("mirrored claude session");
        assert_eq!(cc.provider, "claude-code");
        assert_eq!(cc.title, "Review Micro-VM v2 architecture");
        assert_eq!(
            cc.cage_home_root.as_deref(),
            Some(mirror.mirror_root().as_path())
        );

        // Verify load_canonical_session reads mirrored session safely through pinned cage_home_root.
        let canonical = load_canonical_session(&paths, cc, &BundleDecryption::None)
            .expect("load mirrored claude");
        assert_eq!(canonical.session_id, claude_sid);
        assert_eq!(canonical.messages.len(), 2);

        let codex = mirror_rows
            .iter()
            .find(|r| r.session_id == codex_sid)
            .expect("mirrored codex session");
        assert_eq!(codex.provider, "codex");
        assert_eq!(codex.title, "Audit HCS backend");
        assert_eq!(codex.git_branch, "feat/vm-v2");

        let grok = mirror_rows
            .iter()
            .find(|r| r.session_id == grok_sid)
            .expect("mirrored grok session");
        assert_eq!(grok.provider, "grok");
        assert_eq!(grok.title, "Mirrored Grok Task");
        assert_eq!(grok.message_count, 4);

        let agy = mirror_rows
            .iter()
            .find(|r| r.session_id == agy_sid)
            .expect("mirrored agy session");
        assert_eq!(agy.provider, "antigravity");
        assert_eq!(agy.title, "Build Wave 3A CLI integration");

        // Verify provider filter works on mirrored sessions.
        let filtered = discover_unified_sessions(&paths, false, Some("grok"));
        let filtered_mirror: Vec<&UnifiedSessionRow> = filtered
            .rows
            .iter()
            .filter(|r| r.origin == SessionOrigin::Cage("acct-vm2/vm-mirror".to_string()))
            .collect();
        assert_eq!(filtered_mirror.len(), 1);
        assert_eq!(filtered_mirror[0].session_id, grok_sid);
    }

    #[test]
    fn session_hub_mirrored_corrupt_or_unreadable_first_copy_does_not_suppress_valid_duplicate() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let paths = BerthPaths::new(tmp.path().join("config/berth.json"), state_dir.clone());
        let mirror_root = state_dir
            .join("cages")
            .join("acct-dup")
            .join("sessions-mirror");

        // Claude duplicate 1: empty (0-byte) first copy in `claude/projects/` (scanned BEFORE `claude/`).
        let cc_empty_sid = "dup-claude-empty-001";
        let cc_projects_dir = mirror_root
            .join("claude")
            .join("projects")
            .join("-workspace");
        let cc_top_dir = mirror_root.join("claude").join("-workspace");
        fs::create_dir_all(&cc_projects_dir).unwrap();
        fs::create_dir_all(&cc_top_dir).unwrap();
        fs::write(cc_projects_dir.join(format!("{cc_empty_sid}.jsonl")), b"").unwrap();
        let valid_cc_empty_path = cc_top_dir.join(format!("{cc_empty_sid}.jsonl"));
        fs::write(
            &valid_cc_empty_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "user",
                    "sessionId": cc_empty_sid,
                    "cwd": "/workspace",
                    "message": {"role": "user", "content": "Valid Claude after 0-byte copy"}
                })
            ),
        )
        .unwrap();

        // Claude duplicate 2: corrupt binary/non-JSON first copy in `claude/projects/` followed by valid copy in `claude-code/`.
        let cc_corrupt_sid = "dup-claude-corrupt-002";
        let cc_alt_dir = mirror_root.join("claude-code").join("-workspace");
        fs::create_dir_all(&cc_alt_dir).unwrap();
        fs::write(
            cc_projects_dir.join(format!("{cc_corrupt_sid}.jsonl")),
            b"\xff\xfe<<<corrupt non-json bytes>>>\n",
        )
        .unwrap();
        let valid_cc_corrupt_path = cc_alt_dir.join(format!("{cc_corrupt_sid}.jsonl"));
        fs::write(
            &valid_cc_corrupt_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "user",
                    "sessionId": cc_corrupt_sid,
                    "cwd": "/workspace",
                    "message": {"role": "user", "content": "Valid Claude after corrupt copy"}
                })
            ),
        )
        .unwrap();

        // Codex duplicate 1: empty (0-byte) first copy in `codex/2026/01/01/` (sorted BEFORE `codex/sessions/`).
        let codex_empty_sid = "dup-codex-empty-001";
        let codex_first_dir = mirror_root.join("codex").join("2026").join("01").join("01");
        let codex_valid_dir = mirror_root
            .join("codex")
            .join("sessions")
            .join("2026")
            .join("12")
            .join("23");
        fs::create_dir_all(&codex_first_dir).unwrap();
        fs::create_dir_all(&codex_valid_dir).unwrap();
        fs::write(
            codex_first_dir.join(format!("{codex_empty_sid}.jsonl")),
            b"",
        )
        .unwrap();
        let valid_codex_empty_path = codex_valid_dir.join(format!("{codex_empty_sid}.jsonl"));
        fs::write(
            &valid_codex_empty_path,
            format!(
                "{}\n{}\n",
                serde_json::json!({
                    "type": "session_meta",
                    "payload": {"id": codex_empty_sid, "cwd": "/workspace", "git": {"branch": "fix/dup"}}
                }),
                serde_json::json!({
                    "type": "event_msg",
                    "payload": {"type": "user_message", "message": "Valid Codex after 0-byte copy"}
                })
            ),
        )
        .unwrap();

        // Codex duplicate 2: corrupt invalid UTF-8 / non-JSON first copy followed by valid duplicate.
        let codex_corrupt_sid = "dup-codex-corrupt-002";
        fs::write(
            codex_first_dir.join(format!("{codex_corrupt_sid}.jsonl")),
            b"\x80\x81not-valid-json\n",
        )
        .unwrap();
        let valid_codex_corrupt_path = codex_valid_dir.join(format!("{codex_corrupt_sid}.jsonl"));
        fs::write(
            &valid_codex_corrupt_path,
            format!(
                "{}\n{}\n",
                serde_json::json!({
                    "type": "session_meta",
                    "payload": {"id": codex_corrupt_sid, "cwd": "/workspace", "git": {"branch": "main"}}
                }),
                serde_json::json!({
                    "type": "event_msg",
                    "payload": {"type": "user_message", "message": "Valid Codex after corrupt copy"}
                })
            ),
        )
        .unwrap();

        let res = discover_unified_sessions(&paths, false, None);
        let mirror_rows: Vec<&UnifiedSessionRow> = res
            .rows
            .iter()
            .filter(|r| r.origin == SessionOrigin::Cage("acct-dup/vm-mirror".to_string()))
            .collect();
        assert_eq!(
            mirror_rows.len(),
            4,
            "all 4 valid duplicates must be discovered despite corrupt/empty earlier copies (got {mirror_rows:?})"
        );

        let r_cc1 = mirror_rows
            .iter()
            .find(|r| r.session_id == cc_empty_sid)
            .expect("valid Claude session after 0-byte copy");
        assert_eq!(r_cc1.title, "Valid Claude after 0-byte copy");
        assert_eq!(
            r_cc1.source_path.as_deref(),
            Some(valid_cc_empty_path.as_path())
        );

        let r_cc2 = mirror_rows
            .iter()
            .find(|r| r.session_id == cc_corrupt_sid)
            .expect("valid Claude session after corrupt copy");
        assert_eq!(r_cc2.title, "Valid Claude after corrupt copy");
        assert_eq!(
            r_cc2.source_path.as_deref(),
            Some(valid_cc_corrupt_path.as_path())
        );

        let r_codex1 = mirror_rows
            .iter()
            .find(|r| r.session_id == codex_empty_sid)
            .expect("valid Codex session after 0-byte copy");
        assert_eq!(r_codex1.title, "Valid Codex after 0-byte copy");
        assert_eq!(r_codex1.git_branch, "fix/dup");
        assert_eq!(
            r_codex1.source_path.as_deref(),
            Some(valid_codex_empty_path.as_path())
        );

        let r_codex2 = mirror_rows
            .iter()
            .find(|r| r.session_id == codex_corrupt_sid)
            .expect("valid Codex session after corrupt copy");
        assert_eq!(r_codex2.title, "Valid Codex after corrupt copy");
        assert_eq!(
            r_codex2.source_path.as_deref(),
            Some(valid_codex_corrupt_path.as_path())
        );
    }

    #[test]
    fn r4_p1_06_ledger_keys_and_lookup_isolate_default_and_relocated_provider_profiles() {
        let tmp = tempfile::tempdir().unwrap();
        let real_home = tmp.path().join("home");
        let default_codex = real_home.join(".codex");
        let relocated_codex = tmp.path().join("relocated-codex");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&default_codex).unwrap();
        fs::create_dir_all(&relocated_codex).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let shared_sid = "66666666-6666-4666-8666-666666666666";
        let key_default = host_sync_ledger_entry_key_for_provider_root(
            "codex",
            &ws,
            shared_sid,
            &real_home,
            &default_codex,
        );
        let key_relocated = host_sync_ledger_entry_key_for_provider_root(
            "codex",
            &ws,
            shared_sid,
            &real_home,
            &relocated_codex,
        );
        assert_ne!(
            key_default, key_relocated,
            "default and relocated provider profiles with identical SID MUST map to distinct ledger keys"
        );
        assert!(host_source_path_belongs_to_provider_root(
            "codex",
            &relocated_codex
                .join("sessions/2026/12/30/rollout-1.jsonl")
                .to_string_lossy(),
            &relocated_codex,
        ));
        assert!(!host_source_path_belongs_to_provider_root(
            "codex",
            &default_codex
                .join("sessions/2026/12/30/rollout-1.jsonl")
                .to_string_lossy(),
            &relocated_codex,
        ));
        // Nested relocated profile under `~/.codex/profiles/work` MUST NOT match default `~/.codex`!
        let nested_relocated = default_codex.join("profiles/work");
        assert!(!host_source_path_belongs_to_provider_root(
            "codex",
            &nested_relocated
                .join("sessions/2026/12/30/rollout-2.jsonl")
                .to_string_lossy(),
            &default_codex,
        ));
        assert!(host_source_path_belongs_to_provider_root(
            "codex",
            &nested_relocated
                .join("sessions/2026/12/30/rollout-2.jsonl")
                .to_string_lossy(),
            &nested_relocated,
        ));
    }
}
