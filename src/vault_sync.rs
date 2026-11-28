//! Unified Pure-Rust 4-Backend Session Vault & Multi-Device Sync Engine.
//!
//! Replaces the legacy 13,258-line Bash checkpoint sync runtime across Linux, WSL2, macOS,
//! and native Windows with one immutable-snapshot + digest-bound-tombstone sync model:
//!
//! 1. **`berth`** (default when logged in): Berth Cloud Session Vault (`/api/v1/berth/vault/*`,
//!    1 GiB/user default quota, incremental `GET /changes?since=seq`, tombstones, admin overrides).
//! 2. **`local`**: Dedicated private directory store (no-clobber hard-link publication).
//! 3. **`git`**: GitHub / any Git remote (persistent bare mirror, hardened `git` flags blocking
//!    hooks/fsmonitor/`ext::`/`file://`, `GIT_TERMINAL_PROMPT=0`, fast-forward push + refetch).
//! 4. **`sftp` / `scp`**: Native OpenSSH `sftp -b -` (`C:\Windows\System32\OpenSSH\sftp.exe` on
//!    Windows), Berth-owned `UserKnownHostsFile`, `StrictHostKeyChecking=yes`, zero remote POSIX
//!    shell / `rclone` / `sshpass` requirement!

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::berth::{
    BerthConfig, BerthError, BerthPaths, load_config, resolve_vault_owner_token,
    resolve_vault_owner_token_with_partition, vault_http_request, write_private_file_atomic,
};
use crate::bundle::{
    BuiltBundle, BundleDecryption, BundleEncryption, BundleInputFile, BundleManifest,
    UnpackedBundle, build_bundle, ensure_age_identity, sha256_hex, unpack_bundle,
};
use crate::redact::Redactor;

const MAX_VAULT_DOWNLOAD_BYTES: usize = 110 * 1024 * 1024;
const STORES_CONFIG_FILE: &str = "stores.json";
const LOCAL_INDEX_FILE: &str = "vault-index.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StoreBackendConfig {
    /// Built-in Berth Cloud Session Vault (1 GiB default per-user quota).
    Berth,
    /// Dedicated private local filesystem directory.
    Local { path: PathBuf },
    /// GitHub / Git remote repository with dedicated branch/ref.
    Git {
        url: String,
        #[serde(default = "default_git_branch")]
        branch: String,
    },
    /// OpenSSH SFTP (or `scp://` alias) remote directory with pinned known_hosts.
    Sftp {
        target: String,
        #[serde(default)]
        port: Option<u16>,
        remote_dir: String,
        #[serde(default)]
        identity_file: Option<PathBuf>,
        #[serde(default)]
        known_hosts_file: Option<PathBuf>,
    },
}

fn default_git_branch() -> String {
    "berth-vault".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedStore {
    pub name: String,
    pub backend: StoreBackendConfig,
    #[serde(default)]
    pub encrypt_by_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreRegistryConfig {
    pub schema_version: u32,
    pub active_store: String,
    pub stores: BTreeMap<String, NamedStore>,
}

impl Default for StoreRegistryConfig {
    fn default() -> Self {
        let mut stores = BTreeMap::new();
        stores.insert(
            "berth".to_string(),
            NamedStore {
                name: "berth".to_string(),
                backend: StoreBackendConfig::Berth,
                encrypt_by_default: false,
            },
        );
        Self {
            schema_version: 1,
            active_store: "berth".to_string(),
            stores,
        }
    }
}

/// Summary record for a session snapshot in ANY of the 4 backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRecordSummary {
    pub vault_id: String,
    pub logical_id: String,
    pub revision: i32,
    pub provider: String,
    pub source_session_id: String,
    pub title: String,
    pub description: String,
    pub workspace_hint: String,
    pub git_repo: String,
    pub git_branch: String,
    pub tags: Vec<String>,
    pub message_count: i32,
    pub raw_bytes: i64,
    pub stored_bytes: i64,
    pub sha256: String,
    pub encoding: String,
    pub encrypted: bool,
    pub redacted: bool,
    pub redacted_count: i32,
    pub pinned: bool,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tombstone_sha256: Option<String>,
    #[serde(default)]
    pub change_seq: i64,
    #[serde(default)]
    pub sealed_meta_b64: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncDirection {
    Both,
    PushOnly,
    PullOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BerthQuotaInfo {
    pub user_id: i64,
    pub used_bytes: i64,
    pub reserved_bytes: i64,
    pub quota_bytes: i64,
    pub remaining_bytes: i64,
    pub max_item_bytes: i64,
    pub item_count: i64,
    pub has_custom_quota: bool,
    pub default_quota_bytes: i64,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoreIndexFile {
    pub schema_version: u32,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub last_change_seq: i64,
    pub records: BTreeMap<String, VaultRecordSummary>,
    pub tombstones: BTreeMap<String, TombstoneEntry>,
    /// Berth Cloud `vault_id`s whose live server revision was deferred behind a pending local
    /// delete or defeated a `PushOnly` delete with HTTP 409 after `last_change_seq` advanced.
    /// Any subsequent `PullOnly`/`Both` sync explicitly reconciles these IDs until installed or
    /// confirmed deleted on the server.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pending_reconcile_vault_ids: BTreeSet<String>,
    /// Minimum observed server `change_seq` that a locked reconciliation for `vault_id` MUST
    /// satisfy before installing a record or clearing `pending_reconcile_vault_ids` (closing
    /// concurrent stale-pull races where a losing delete settled at an older `source_change_seq`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_reconcile_min_seq: BTreeMap<String, i64>,
    /// Monotonic per-ID reconciliation generation bumped on every deferral or 409 conflict so
    /// a concurrent pull/404-check that snapshotted an older generation can NEVER clear a newer
    /// reconciliation request!
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_reconcile_gen: BTreeMap<String, u64>,
    /// True once `pending_reconcile_min_seq` uses strictly per-ID evidence (never feed-wide
    /// `last_change_seq` written by legacy R10 PushOnly 409). Legacy indexes without this marker
    /// automatically heal inflated per-ID floors on load so real server winners always converge!
    #[serde(default)]
    pub reconcile_min_seq_per_id_v2: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TombstoneEntry {
    pub vault_id: String,
    pub logical_id: String,
    pub sha256: String,
    pub deleted_at: DateTime<Utc>,
    #[serde(default)]
    pub propagated: bool,
    #[serde(default)]
    pub change_seq: i64,
    /// Server `change_seq` of the record being deleted when an offline delete intent was created;
    /// passed as `?expected_change_seq=` during propagation so a stale delete NEVER destroys a
    /// newer server-side revival!
    #[serde(default)]
    pub source_change_seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub store_name: String,
    pub pushed: usize,
    pub pulled: usize,
    pub tombstones_applied: usize,
    pub dry_run: bool,
}

/// Validates a 64-character lowercase hex SHA-256 digest before it may ever enter
/// any filesystem path, Git object path, or OpenSSH SFTP batch command.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Restricts store names to a single safe path component `[A-Za-z0-9_-]{1,64}`.
pub fn validate_store_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!(
            "invalid store name `{name}`: must be 1-64 characters of [A-Za-z0-9_-] and not start with `-`"
        );
    }
    Ok(())
}

fn is_safe_vault_id(vid: &str) -> bool {
    !vid.is_empty() && !vid.bytes().any(|b| b < 0x20 || b == b'/' || b == b'\\')
}

fn tombstone_key_for(vault_id: &str, sha256: &str) -> String {
    if vault_id.starts_with("vlt_") {
        vault_id.to_string()
    } else {
        sha256.to_string()
    }
}

fn find_tombstone_key(
    tombstones: &BTreeMap<String, TombstoneEntry>,
    vault_id: &str,
    sha256: &str,
) -> Option<String> {
    if vault_id.starts_with("vlt_") {
        if tombstones.contains_key(vault_id) {
            return Some(vault_id.to_string());
        }
        // Backward compatibility with pre-R8 sha256-keyed tombstones ONLY when they belong to this
        // exact `vault_id` (or carry an empty `vault_id`).
        if let Some(ts) = tombstones.get(sha256) {
            if ts.vault_id == vault_id || ts.vault_id.is_empty() {
                return Some(sha256.to_string());
            }
        }
        None
    } else if tombstones.contains_key(sha256) {
        Some(sha256.to_string())
    } else {
        None
    }
}

fn remove_matching_tombstone(
    tombstones: &mut BTreeMap<String, TombstoneEntry>,
    vault_id: &str,
    sha256: &str,
) {
    if vault_id.starts_with("vlt_") {
        tombstones.remove(vault_id);
        let remove_legacy = tombstones
            .get(sha256)
            .is_some_and(|ts| ts.vault_id == vault_id || ts.vault_id.is_empty());
        if remove_legacy {
            tombstones.remove(sha256);
        }
    } else {
        tombstones.remove(sha256);
    }
}

fn unlink_blob_if_unreferenced(
    dir: &Path,
    records: &BTreeMap<String, VaultRecordSummary>,
    sha256: &str,
    excluding_vault_id: Option<&str>,
) -> Result<()> {
    let still_referenced = records
        .iter()
        .any(|(k, r)| r.sha256 == sha256 && excluding_vault_id.is_none_or(|ex| k != ex));
    if still_referenced {
        return Ok(());
    }
    let blob_path = dir
        .join("objects")
        .join(&sha256[..2])
        .join(format!("{sha256}.bhv1"));
    if let Err(err) = fs::remove_file(&blob_path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err)
                .with_context(|| format!("unlink unreferenced bundle {}", blob_path.display()));
        }
    }
    Ok(())
}

/// Validates EVERY digest in a deserialized remote or local `StoreIndexFile` BEFORE
/// any path or SFTP batch command is constructed (fail-closed defense against P0 batch injection).
pub fn validate_store_index(idx: &StoreIndexFile) -> Result<()> {
    for (vid, rec) in &idx.records {
        if !is_safe_vault_id(vid) {
            bail!("invalid vault_id `{vid}` in store index");
        }
        if !is_valid_sha256_hex(&rec.sha256) {
            bail!(
                "invalid SHA-256 digest `{}` for record `{vid}` in store index",
                rec.sha256
            );
        }
    }
    for (key, ts) in &idx.tombstones {
        if !is_valid_sha256_hex(&ts.sha256) {
            bail!("invalid SHA-256 digest in store index tombstone `{key}`");
        }
        let key_ok = is_valid_sha256_hex(key)
            || (key.starts_with("vlt_") && is_safe_vault_id(key) && key == &ts.vault_id);
        if !key_ok {
            bail!("invalid tombstone key `{key}` in store index");
        }
    }
    for vid in &idx.pending_reconcile_vault_ids {
        if !is_safe_vault_id(vid) {
            bail!("invalid pending_reconcile_vault_id `{vid}` in store index");
        }
    }
    Ok(())
}

/// Reads a regular file while refusing symlinks (uses `O_NOFOLLOW` on Unix to prevent TOCTOU).
pub fn read_regular_file_no_symlink(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to read symlinked file {}", path.display());
    }
    if !meta.is_file() {
        bail!("refusing to read non-regular file {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open regular file {}", path.display()))?;
        let mut buf = Vec::with_capacity(meta.len().min(64 * 1024 * 1024) as usize);
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        fs::read(path).with_context(|| format!("read {}", path.display()))
    }
}

/// Loads `stores.json`, failing closed if the file exists but is unreadable or corrupted.
pub fn load_store_registry_checked(paths: &BerthPaths) -> Result<StoreRegistryConfig> {
    let file = paths.state_dir.join(STORES_CONFIG_FILE);
    if !file.exists() {
        return Ok(StoreRegistryConfig::default());
    }
    let raw = fs::read_to_string(&file)
        .with_context(|| format!("read store registry {}", file.display()))?;
    let mut cfg: StoreRegistryConfig = serde_json::from_str(&raw).with_context(|| {
        format!(
            "parse store registry {} (refusing to silently overwrite corrupted registry)",
            file.display()
        )
    })?;
    cfg.stores
        .entry("berth".to_string())
        .or_insert_with(|| NamedStore {
            name: "berth".to_string(),
            backend: StoreBackendConfig::Berth,
            encrypt_by_default: false,
        });
    Ok(cfg)
}

pub fn load_store_registry(paths: &BerthPaths) -> StoreRegistryConfig {
    load_store_registry_checked(paths).unwrap_or_default()
}

pub fn save_store_registry(paths: &BerthPaths, cfg: &StoreRegistryConfig) -> Result<()> {
    fs::create_dir_all(&paths.state_dir)?;
    let file = paths.state_dir.join(STORES_CONFIG_FILE);
    let data = serde_json::to_vec_pretty(cfg)?;
    write_private_file_atomic(&file, &data).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

pub fn local_cache_root(paths: &BerthPaths) -> PathBuf {
    paths.state_dir.join("vault-cache")
}

fn store_backend_fingerprint(backend: &StoreBackendConfig) -> String {
    let raw = match backend {
        StoreBackendConfig::Berth => "berth".to_string(),
        StoreBackendConfig::Local { path } => format!("local:{}", path.display()),
        StoreBackendConfig::Git { url, branch } => format!("git:{}#{}", url.trim(), branch.trim()),
        StoreBackendConfig::Sftp {
            target,
            port,
            remote_dir,
            ..
        } => format!("sftp:{target}:{}:{remote_dir}", port.unwrap_or(22)),
    };
    sha256_hex(raw.as_bytes())[..12].to_string()
}

/// Returns the Berth Cloud cache root bound strictly to `(central_origin, exact_owner_key)`
/// so degrading from a stale JWT to a different API key owner can NEVER mix cached bytes!
pub fn berth_cache_root_for_owner(paths: &BerthPaths, central_url: &str, owner_key: &str) -> PathBuf {
    let origin = central_url.trim().trim_end_matches('/').to_ascii_lowercase();
    let h = sha256_hex(format!("{origin}|{owner_key}").as_bytes());
    paths
        .state_dir
        .join("vault-cache")
        .join("stores")
        .join(format!("berth_{}", &h[..16]))
}

pub fn store_cache_root_for_backend(
    paths: &BerthPaths,
    store_name: &str,
    backend: &StoreBackendConfig,
) -> Result<PathBuf> {
    validate_store_name(store_name)?;
    if matches!(backend, StoreBackendConfig::Berth) {
        return store_cache_root(paths, store_name);
    }
    let fp = store_backend_fingerprint(backend);
    Ok(paths
        .state_dir
        .join("vault-cache")
        .join("stores")
        .join(format!("{store_name}_{fp}")))
}

/// Resolves `(central_url, bearer_token, owner_bound_cache_root)` in a SINGLE step so every
/// online Berth Cloud request and its local offline cache directory are bound to the EXACT same
/// authenticated principal (never writing an API-key owner's data into a stale JWT owner's cache!).
pub fn berth_resolve_owner_session(paths: &BerthPaths) -> Result<(String, String, PathBuf)> {
    let mut cfg = load_berth_config(paths).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (token, _kind, owner_key) =
        resolve_vault_owner_token_with_partition(&mut cfg, paths).map_err(|e| anyhow::anyhow!("{e}"))?;
    let cache = berth_cache_root_for_owner(paths, &cfg.central_url, &owner_key);
    Ok((cfg.central_url, token, cache))
}

/// Redacts embedded credentials from ANY RFC 3986 `<scheme>://userinfo@host` URL (regardless
/// of scheme or punctuation inside userinfo) as well as SCP-style `user:pass@host:path` tokens
/// before logging, displaying, or returning errors.
pub fn sanitize_url_credentials(raw: &str) -> String {
    let mut out = raw.to_string();
    // Pass 1: Redact userinfo in ANY `<scheme>://userinfo@host` URL.
    let mut cursor = 0usize;
    while let Some(rel_idx) = out[cursor..].find("://") {
        let sep_idx = cursor + rel_idx;
        // Walk backward over valid RFC 3986 scheme characters `[A-Za-z][A-Za-z0-9+.-]*`.
        let bytes = out.as_bytes();
        let mut scheme_start = sep_idx;
        while scheme_start > 0 {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let valid_scheme = scheme_start < sep_idx && bytes[scheme_start].is_ascii_alphabetic();
        let start = sep_idx + 3;
        if !valid_scheme {
            cursor = start;
            continue;
        }
        let rest = &out[start..];
        // Stop authority scan ONLY at path/query/fragment delimiters or ASCII whitespace so
        // quotes, parentheses, or backticks inside a password can NEVER stop before `@`!
        let end_offset = rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let authority = &rest[..end_offset];
        if let Some(at_pos) = authority.rfind('@') {
            let replacement = "<redacted>@";
            out.replace_range(start..start + at_pos + 1, replacement);
            cursor = start + replacement.len();
        } else {
            cursor = start + end_offset;
        }
    }

    // Pass 2: Redact SCP-style `user:pass@host:path` tokens even if the remote path itself
    // contains `://` (only ignore `://` when it appears BEFORE the `@`, i.e., as a URI scheme!).
    // Whenever an SCP credential boundary is ambiguous (e.g. passwords containing `@` followed by
    // another `:` before the real host delimiter, or missing host `:`), redact the ENTIRE remote
    // token to `<redacted-remote>` instead of guessing and risking a password-suffix leak!
    let mut result = String::with_capacity(out.len());
    let mut idx = 0usize;
    let bytes = out.as_bytes();
    while idx < bytes.len() {
        if bytes[idx].is_ascii_whitespace() {
            let ws_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            result.push_str(&out[ws_start..idx]);
        } else {
            let tok_start = idx;
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let tok = &out[tok_start..idx];
            let lead_len = tok
                .bytes()
                .take_while(|b| matches!(b, b'\'' | b'"' | b'`' | b'(' | b'<' | b'['))
                .count();
            let trail_len = tok[lead_len..]
                .bytes()
                .rev()
                .take_while(|b| matches!(b, b'\'' | b'"' | b'`' | b')' | b'>' | b']' | b',' | b';' | b'.'))
                .count();
            let core_end = tok.len() - trail_len;
            let core = &tok[lead_len..core_end];
            let scheme_sep = core.find("://").unwrap_or(core.len());
            let before_scheme = &core[..scheme_sep];
            if let Some(first_at) = before_scheme.find('@') {
                let first_userinfo = &before_scheme[..first_at];
                if first_userinfo.contains(':') && first_userinfo != "<redacted>" {
                    let pre_slash = before_scheme.split('/').next().unwrap_or(before_scheme);
                    let last_at_pre_slash = pre_slash.rfind('@').unwrap_or(first_at);
                    let between_ats = if last_at_pre_slash > first_at {
                        &pre_slash[first_at + 1..last_at_pre_slash]
                    } else {
                        ""
                    };
                    let after_last_at = &core[last_at_pre_slash + 1..];
                    let host_valid = if let Some(rest) = after_last_at.strip_prefix('[') {
                        if let Some(end_bracket) = rest.find("]:") {
                            let host = &rest[..end_bracket];
                            !host.is_empty() && !host.contains('/') && !host.contains('@')
                        } else {
                            false
                        }
                    } else if let Some(colon) = after_last_at.find(':') {
                        let host = &after_last_at[..colon];
                        !host.is_empty() && !host.contains('/') && !host.contains('@')
                    } else {
                        false
                    };
                    result.push_str(&tok[..lead_len]);
                    if !between_ats.contains(':') && host_valid {
                        result.push_str("<redacted>@");
                        result.push_str(after_last_at);
                    } else {
                        result.push_str("<redacted-remote>");
                    }
                    result.push_str(&tok[core_end..]);
                    continue;
                }
            }
            result.push_str(tok);
        }
    }
    result
}

fn leading_uri_scheme_sep(s: &str) -> Option<usize> {
    let sep = s.find("://")?;
    if sep == 0 {
        return None;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if bytes[1..sep]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some(sep)
    } else {
        None
    }
}

/// Whole-value sanitizer for a single configured Git remote URL (e.g. `stores.json` display).
/// Parses strictly from index 0 (valid URI scheme OR unambiguous SCP-style remote) and fails
/// closed to `<redacted-remote>` whenever credentials appear inside whitespace, nested URIs,
/// or ambiguous syntax (e.g. `alice:secret@host:org/https://bob:inner@other/repo.git`)!
pub fn sanitize_remote_url_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(sep) = leading_uri_scheme_sep(trimmed) {
        let auth_start = sep + 3;
        let rest = &trimmed[auth_start..];
        let auth_end = rest
            .find(|c: char| matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let suffix = &rest[auth_end..];
        let has_ws_or_ctrl = trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20);
        // Strip from the EARLIEST of `?` or `#` so fragment-before-query credentials
        // (`#secret?foo`) can NEVER leak before `?` in JSON or text store listings!
        let sanitized_suffix = if let Some(pos) = suffix.find(['?', '#']) {
            let delim = &suffix[pos..pos + 1];
            format!("{}{delim}<redacted>", &suffix[..pos])
        } else {
            suffix.to_string()
        };
        if let Some(at_pos) = authority.rfind('@') {
            let hostport = &authority[at_pos + 1..];
            if hostport.is_empty()
                || hostport.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
                || suffix.contains('@')
                || suffix.contains("://")
            {
                return "<redacted-remote>".to_string();
            }
            return format!(
                "{}<redacted>@{}{}",
                &trimmed[..auth_start],
                hostport,
                sanitized_suffix
            );
        }
        if suffix.contains('@') || suffix.contains("://") || has_ws_or_ctrl {
            if trimmed.contains('@') {
                return "<redacted-remote>".to_string();
            }
        }
        return format!("{}{}{}", &trimmed[..auth_start], authority, sanitized_suffix);
    }

    // Not starting with an explicit URI scheme: fail closed on any nested `://` or whitespace
    // whenever `@` is present so an outer credential prefix can NEVER be copied verbatim!
    if trimmed.contains('@') {
        if trimmed.contains("://")
            || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
        {
            return "<redacted-remote>".to_string();
        }
        // Strict unambiguous SCP syntax: `[userinfo@]host:path` with no `/` before `:`,
        // single `@` in host prefix, clean hostname, and no `@` in path.
        if let Some(colon) = trimmed.find(':') {
            let prefix = &trimmed[..colon];
            let path_part = &trimmed[colon..];
            if !prefix.contains('/') && !path_part.contains('@') {
                if let Some(at) = prefix.rfind('@') {
                    let userinfo = &prefix[..at];
                    let host = &prefix[at + 1..];
                    let host_ok = !host.is_empty()
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
                    if host_ok && !userinfo.contains('@') {
                        return format!("<redacted>@{host}{path_part}");
                    }
                }
            }
        }
        return "<redacted-remote>".to_string();
    }
    trimmed.to_string()
}

/// Returns a copy of `NamedStore` with any embedded remote URL credentials redacted for safe output.
pub fn sanitize_named_store(store: &NamedStore) -> NamedStore {
    let mut cloned = store.clone();
    if let StoreBackendConfig::Git { ref mut url, .. } = cloned.backend {
        *url = sanitize_remote_url_value(url);
    }
    cloned
}

/// Returns a copy of `StoreRegistryConfig` with any embedded remote URL credentials redacted.
pub fn sanitize_store_registry(reg: &StoreRegistryConfig) -> StoreRegistryConfig {
    let mut cloned = reg.clone();
    for store in cloned.stores.values_mut() {
        *store = sanitize_named_store(store);
    }
    cloned
}

/// Returns the isolated per-store cache root bound strictly to (issuer + active vault owner) for
/// Berth Cloud and (name + canonical backend destination) for named stores so identity/remote
/// switches never cross-pollinate cached objects or pending uploads.
pub fn store_cache_root(paths: &BerthPaths, store_name: &str) -> Result<PathBuf> {
    validate_store_name(store_name)?;
    if store_name == "berth" {
        let partition = crate::berth::load_config(paths)
            .ok()
            .flatten()
            .map(|c| {
                let now_unix = Utc::now().timestamp();
                let has_api_key = !c.api_key.trim().is_empty();
                // Align strictly with `UserAuthSession::is_expiring_within`: a JWT with
                // `expires_at_unix == None` is treated as live (non-expiring), matching online selection!
                let session_live = c.user_session.as_ref().is_some_and(|u| {
                    !u.access_token.trim().is_empty()
                        && (u.expires_at_unix.is_none_or(|exp| exp > now_unix)
                            || (!has_api_key
                                && u.refresh_token
                                    .as_deref()
                                    .is_some_and(|r| !r.trim().is_empty())))
                });
                let owner = if session_live {
                    let u = c.user_session.as_ref().unwrap();
                    if !u.email.trim().is_empty() {
                        format!("user:{}", u.email.trim().to_ascii_lowercase())
                    } else if u.user_id > 0 {
                        format!("uid:{}", u.user_id)
                    } else {
                        format!("jwt:{}", &sha256_hex(u.access_token.trim().as_bytes())[..16])
                    }
                } else if has_api_key {
                    format!("key:{}", &sha256_hex(c.api_key.trim().as_bytes())[..16])
                } else {
                    "anon".to_string()
                };
                berth_cache_root_for_owner(paths, &c.central_url, &owner)
            })
            .unwrap_or_else(|| paths.state_dir.join("vault-cache").join("stores").join("berth"));
        Ok(partition)
    } else {
        let suffix = load_store_registry_checked(paths)
            .ok()
            .and_then(|reg| reg.stores.get(store_name).map(|s| store_backend_fingerprint(&s.backend)));
        let dir_name = match suffix {
            Some(fp) => format!("{store_name}_{fp}"),
            None => store_name.to_string(),
        };
        Ok(paths.state_dir.join("vault-cache").join("stores").join(dir_name))
    }
}

/// Lists all per-store cache roots belonging to the CURRENTLY registered stores / active owner
/// (never exposing another Berth user's or replaced store destination's cache partition).
/// When `berth_cache_override` is supplied from a live online Berth resolution, that EXACT
/// authenticated owner partition is used for the `berth` store so online and offline items
/// can never mix two principals in one listing.
pub fn all_local_cache_roots_with_berth_override(
    paths: &BerthPaths,
    berth_cache_override: Option<&Path>,
) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let reg = load_store_registry(paths);
    for (name, store) in &reg.stores {
        let dir_res = if name == "berth" {
            if let Some(ov) = berth_cache_override {
                Ok(ov.to_path_buf())
            } else {
                store_cache_root(paths, name)
            }
        } else {
            store_cache_root_for_backend(paths, name, &store.backend)
        };
        if let Ok(dir) = dir_res {
            if dir.is_dir() {
                out.push((name.clone(), dir));
            }
        }
    }
    out
}

pub fn all_local_cache_roots(paths: &BerthPaths) -> Vec<(String, PathBuf)> {
    all_local_cache_roots_with_berth_override(paths, None)
}

pub fn default_age_identity_path(paths: &BerthPaths) -> PathBuf {
    paths.config_file
        .parent()
        .unwrap_or(&paths.state_dir)
        .join("identity.agekey")
}

pub fn format_bytes_human(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn render_quota_bar(used: i64, quota: i64, width: usize) -> String {
    if quota <= 0 {
        return format!("[{}] disabled", "-".repeat(width));
    }
    let ratio = (used.max(0) as f64 / quota as f64).clamp(0.0, 1.0);
    let filled = (ratio * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!(
        "[{}{}] {:.1}% ({} / {})",
        "#".repeat(filled),
        ".".repeat(empty),
        ratio * 100.0,
        format_bytes_human(used),
        format_bytes_human(quota)
    )
}

fn remote_contains_embedded_credentials(url: &str) -> bool {
    if let Some(sep) = url.find("://") {
        let rest = &url[sep + 3..];
        // Do NOT stop at whitespace: pasted userinfo containing spaces before `@` must still
        // trigger credential omission!
        let end = rest
            .find(|c: char| matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        return rest[..end].contains('@');
    }
    url.find('@')
        .is_some_and(|at| url[..at].contains(':'))
}

/// Validates Git URLs and branch names against option injection (`-`), remote-helper
/// syntax (`helper::...`), whitespace, and unsafe schemes (`file://`, `ext::`).
pub fn validate_git_remote_args(url: &str, branch: &str) -> Result<()> {
    let url = url.trim();
    let branch = branch.trim();
    // Never echo malformed remote arguments (empty, leading `-`, whitespace/control chars)
    // into diagnostics so pasted credentials with embedded spaces can NEVER leak!
    if url.is_empty()
        || url.starts_with('-')
        || url.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
    {
        bail!(
            "invalid git remote URL: must be non-empty, must not start with `-`, and must not contain whitespace or control characters"
        );
    }
    let has_creds = remote_contains_embedded_credentials(url) || url.contains('@');
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("ext:") || lower.starts_with("file:") || url.contains("::") {
        if has_creds {
            bail!(
                "unsupported git remote URL (omitted because it contains userinfo/credentials): only `https://`, `ssh://`, or `git@host:org/repo.git` are permitted (file:// and remote helpers like ext:: are blocked)"
            );
        }
        bail!(
            "unsupported git remote URL `{}`: only `https://`, `ssh://`, or `git@host:org/repo.git` are permitted (file:// and remote helpers like ext:: are blocked)",
            sanitize_remote_url_value(url)
        );
    }
    let is_scp_style = if let Some((lhs, rhs)) = url.split_once(':') {
        if let Some((user, host)) = lhs.split_once('@') {
            !user.is_empty()
                && !user.starts_with('-')
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && !host.is_empty()
                && !host.starts_with('-')
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                && !rhs.is_empty()
                && !rhs.starts_with('-')
                && !rhs.starts_with(':')
        } else {
            false
        }
    } else {
        false
    };
    if lower.starts_with("https://") {
        let after_scheme = &url["https://".len()..];
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        if authority.contains('@') {
            bail!(
                "plaintext credentials/userinfo in HTTPS git remote URL are forbidden; configure a git credential helper instead"
            );
        }
        if after_scheme.contains('?') || after_scheme.contains('#') {
            bail!(
                "query parameters and fragments in HTTPS git remote URL are forbidden (may carry embedded tokens); use a clean repository URL and credential helper"
            );
        }
    }
    if lower.starts_with("ssh://") {
        let after_scheme = &url["ssh://".len()..];
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        if let Some((userinfo, _)) = authority.split_once('@') {
            if userinfo.contains(':') {
                bail!(
                    "plaintext passwords in SSH git remote URL are forbidden; use SSH keys or ssh-agent instead"
                );
            }
        }
        if after_scheme.contains('?') || after_scheme.contains('#') {
            bail!(
                "query parameters and fragments in SSH git remote URL are forbidden; use a clean repository URL"
            );
        }
    }
    let allowed = lower.starts_with("https://") || lower.starts_with("ssh://") || is_scp_style;
    if !allowed {
        if has_creds {
            bail!(
                "unsupported git remote URL (omitted because it contains embedded credentials): only `https://`, `ssh://`, or `git@host:org/repo.git` are permitted (file:// and ext:: are blocked)"
            );
        }
        bail!(
            "unsupported git remote URL `{}`: only `https://`, `ssh://`, or `git@host:org/repo.git` are permitted (file:// and ext:: are blocked)",
            sanitize_url_credentials(url)
        );
    }
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.contains("..")
        || branch.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
    {
        bail!("invalid git branch name `{branch}`");
    }
    Ok(())
}

/// Parses an `sftp://user@host[:port]/abs/path` or `scp://user@host[:port]/abs/path` URL.
pub fn parse_sftp_url(raw: &str) -> Result<(String, Option<u16>, String)> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20 || b == b'"' || b == b'\'' || b == b'\\') {
        bail!("SFTP/SCP URL must not contain whitespace, quotes, or control characters");
    }
    let rest = trimmed
        .strip_prefix("sftp://")
        .or_else(|| trimmed.strip_prefix("scp://"))
        .ok_or_else(|| anyhow::anyhow!("remote URL must start with `sftp://` or `scp://`"))?;
    let Some((authority, path_part)) = rest.split_once('/') else {
        bail!("SFTP/SCP URL must include an absolute remote directory path, e.g. sftp://user@host/srv/berth-vault");
    };
    if authority.is_empty() || authority.starts_with('-') {
        bail!("invalid SFTP host authority `{authority}`");
    }
    let remote_dir = format!("/{}", path_part.trim_start_matches('/'));
    if remote_dir.split('/').any(|seg| seg == "..") {
        bail!("SFTP remote directory must not contain `..` path traversal segments");
    }
    if authority.contains('@') {
        let (user_part, host_port) = authority.split_once('@').unwrap();
        if user_part.is_empty() || user_part.starts_with('-') {
            bail!("invalid SFTP username `{user_part}`");
        }
        if user_part.contains(':') {
            bail!("plaintext passwords in SFTP/SCP URLs are forbidden; use SSH keys or ssh-agent");
        }
        let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
            let parsed_port: u16 = p.parse().context("invalid SFTP port")?;
            (h, Some(parsed_port))
        } else {
            (host_port, None)
        };
        if host.is_empty() || host.starts_with('-') {
            bail!("invalid SFTP hostname `{host}`");
        }
        return Ok((format!("{user_part}@{host}"), port, remote_dir));
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed_port: u16 = p.parse().context("invalid SFTP port")?;
        (h, Some(parsed_port))
    } else {
        (authority, None)
    };
    if host.is_empty() || host.starts_with('-') {
        bail!("invalid SFTP hostname `{host}`");
    }
    Ok((host.to_string(), port, remote_dir))
}

// ---------------------------------------------------------------------------
// Backend 1: Berth Cloud Session Vault (`berth`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BerthApiEnvelope<T> {
    code: i64,
    #[serde(default)]
    message: String,
    data: Option<T>,
}

fn load_berth_config(paths: &BerthPaths) -> Result<BerthConfig, BerthError> {
    load_config(paths)?.ok_or(BerthError::NotConfigured)
}

pub fn berth_vault_quota(paths: &BerthPaths) -> Result<BerthQuotaInfo> {
    let mut cfg = load_berth_config(paths).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (token, _) = resolve_vault_owner_token(&mut cfg, paths).map_err(|e| anyhow::anyhow!("{e}"))?;
    let resp = vault_http_request(
        &cfg.central_url,
        &token,
        "GET",
        "/api/v1/berth/vault/quota",
        &[],
        None,
        1024 * 1024,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault quota failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    let env: BerthApiEnvelope<BerthQuotaInfo> = serde_json::from_slice(&resp.body)?;
    if env.code != 0 {
        bail!("Berth Cloud Vault error: {}", env.message);
    }
    env.data.context("missing quota data in response")
}

fn berth_vault_quota_with_auth(central_url: &str, token: &str) -> Result<BerthQuotaInfo> {
    let resp = vault_http_request(
        central_url,
        token,
        "GET",
        "/api/v1/berth/vault/quota",
        &[],
        None,
        1024 * 1024,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault quota failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    let env: BerthApiEnvelope<BerthQuotaInfo> = serde_json::from_slice(&resp.body)?;
    if env.code != 0 {
        bail!("Berth Cloud Vault error: {}", env.message);
    }
    env.data.context("missing quota data in response")
}

fn berth_vault_list_with_auth(
    central_url: &str,
    token: &str,
    provider: Option<&str>,
    query: Option<&str>,
) -> Result<(Vec<VaultRecordSummary>, BerthQuotaInfo)> {
    let mut all_items: Vec<VaultRecordSummary> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut last_quota: Option<BerthQuotaInfo> = None;
    let mut offset = 0usize;
    let page_limit = 200usize;
    for _page in 0..50 {
        let mut qs = vec![format!("limit={page_limit}"), format!("offset={offset}")];
        if let Some(p) = provider.filter(|s| !s.trim().is_empty()) {
            let norm = crate::session_hub::provider_slug_for_agent(p.trim());
            qs.push(format!("provider={}", urlencoding::encode(norm)));
        }
        if let Some(q) = query.filter(|s| !s.trim().is_empty()) {
            qs.push(format!("q={}", urlencoding::encode(q.trim())));
        }
        let path = format!("/api/v1/berth/vault/sessions?{}", qs.join("&"));
        let resp = vault_http_request(
            central_url,
            token,
            "GET",
            &path,
            &[],
            None,
            8 * 1024 * 1024,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        if resp.status != 200 {
            bail!(
                "Berth Cloud Vault list failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        #[derive(Deserialize)]
        struct ListPayload {
            items: Vec<VaultRecordSummary>,
            quota: BerthQuotaInfo,
        }
        let env: BerthApiEnvelope<ListPayload> = serde_json::from_slice(&resp.body)?;
        if env.code != 0 {
            bail!("Berth Cloud Vault list error: {}", env.message);
        }
        let data = env.data.context("missing list payload")?;
        let page_len = data.items.len();
        last_quota = Some(data.quota);
        let mut added_any = false;
        for item in data.items {
            if seen_ids.insert(item.vault_id.clone()) {
                all_items.push(item);
                added_any = true;
            }
        }
        if page_len < page_limit || !added_any {
            break;
        }
        offset += page_len;
    }
    let quota = last_quota.context("missing quota payload")?;
    Ok((all_items, quota))
}

pub fn berth_vault_list_with_owner_cache(
    paths: &BerthPaths,
    provider: Option<&str>,
    query: Option<&str>,
) -> Result<(Vec<VaultRecordSummary>, BerthQuotaInfo, PathBuf)> {
    let (central_url, token, owner_cache) = berth_resolve_owner_session(paths)?;
    let (items, quota) = berth_vault_list_with_auth(&central_url, &token, provider, query)?;
    Ok((items, quota, owner_cache))
}

pub fn berth_vault_list(
    paths: &BerthPaths,
    provider: Option<&str>,
    query: Option<&str>,
) -> Result<(Vec<VaultRecordSummary>, BerthQuotaInfo)> {
    let (items, quota, _) = berth_vault_list_with_owner_cache(paths, provider, query)?;
    Ok((items, quota))
}

fn berth_vault_upload_with_auth(
    central_url: &str,
    token: &str,
    bundle: &BuiltBundle,
    pinned: bool,
    redacted: bool,
) -> Result<(VaultRecordSummary, BerthQuotaInfo)> {
    let sealed_meta_b64 = bundle
        .sealed_meta
        .as_ref()
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b));

    let meta_json = if bundle.encrypted {
        serde_json::json!({
            "logical_id": bundle.manifest.logical_id,
            "provider": bundle.manifest.provider,
            "sealed_meta_b64": sealed_meta_b64,
            "message_count": bundle.manifest.message_count,
            "raw_bytes": bundle.raw_bytes,
            "encoding": bundle.encoding,
            "encrypted": true,
            "redacted": redacted,
            "redacted_count": bundle.manifest.redaction.total_redactions,
            "schema_version": bundle.manifest.schema_version,
            "pinned": pinned,
        })
    } else {
        serde_json::json!({
            "logical_id": bundle.manifest.logical_id,
            "provider": bundle.manifest.provider,
            "source_session_id": bundle.manifest.source_session_id,
            "title": bundle.manifest.title,
            "description": bundle.manifest.description,
            "workspace_hint": bundle.manifest.workspace_hint,
            "git_repo": bundle.manifest.git_repo,
            "git_branch": bundle.manifest.git_branch,
            "tags": bundle.manifest.tags,
            "message_count": bundle.manifest.message_count,
            "raw_bytes": bundle.raw_bytes,
            "encoding": bundle.encoding,
            "encrypted": false,
            "redacted": redacted,
            "redacted_count": bundle.manifest.redaction.total_redactions,
            "schema_version": bundle.manifest.schema_version,
            "pinned": pinned,
        })
    };

    let meta_b64 = base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&meta_json)?);
    let headers = [
        ("X-Berth-Vault-Meta", meta_b64),
        ("X-Berth-Vault-SHA256", bundle.sha256.clone()),
        ("Content-Type", "application/octet-stream".to_string()),
    ];

    let resp = vault_http_request(
        central_url,
        token,
        "PUT",
        "/api/v1/berth/vault/sessions",
        &headers,
        Some(&bundle.bytes),
        4 * 1024 * 1024,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    if resp.status == 413 {
        let body_str = String::from_utf8_lossy(&resp.body);
        bail!("Berth Cloud Vault quota exceeded (HTTP 413): {body_str}");
    }
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault upload failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    #[derive(Deserialize)]
    struct UploadPayload {
        item: VaultRecordSummary,
        quota: BerthQuotaInfo,
    }
    let env: BerthApiEnvelope<UploadPayload> = serde_json::from_slice(&resp.body)?;
    if env.code != 0 {
        bail!("Berth Cloud Vault upload error: {}", env.message);
    }
    let data = env.data.context("missing upload payload")?;
    Ok((data.item, data.quota))
}

pub fn berth_vault_upload(
    paths: &BerthPaths,
    bundle: &BuiltBundle,
    pinned: bool,
    redacted: bool,
) -> Result<(VaultRecordSummary, BerthQuotaInfo)> {
    let (central_url, token, _cache) = berth_resolve_owner_session(paths)?;
    berth_vault_upload_with_auth(&central_url, &token, bundle, pinned, redacted)
}

fn berth_vault_download_raw_with_auth(
    central_url: &str,
    token: &str,
    vault_id: &str,
) -> Result<(VaultRecordSummary, Vec<u8>)> {
    let url_path = format!("/api/v1/berth/vault/sessions/{}", urlencoding::encode(vault_id));
    let resp = vault_http_request(
        central_url,
        token,
        "GET",
        &url_path,
        &[],
        None,
        MAX_VAULT_DOWNLOAD_BYTES,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault download failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    let meta_b64 = resp
        .headers
        .get("x-berth-vault-meta")
        .context("missing X-Berth-Vault-Meta on download")?;
    let meta_raw = base64::engine::general_purpose::STANDARD.decode(meta_b64)?;
    let summary: VaultRecordSummary = serde_json::from_slice(&meta_raw)?;
    if sha256_hex(&resp.body) != summary.sha256 {
        bail!(
            "Berth Cloud Vault digest mismatch for `{vault_id}` (expected {}, got {})",
            summary.sha256,
            sha256_hex(&resp.body)
        );
    }
    Ok((summary, resp.body))
}

pub fn berth_vault_download_raw(
    paths: &BerthPaths,
    vault_id: &str,
) -> Result<(VaultRecordSummary, Vec<u8>)> {
    let (central_url, token, _cache) = berth_resolve_owner_session(paths)?;
    berth_vault_download_raw_with_auth(&central_url, &token, vault_id)
}

pub fn berth_vault_download(
    paths: &BerthPaths,
    vault_id: &str,
    decryption: &BundleDecryption,
) -> Result<(VaultRecordSummary, UnpackedBundle)> {
    let (summary, body) = berth_vault_download_raw(paths, vault_id)?;
    let unpacked = unpack_bundle(
        &body,
        Some(&summary.sha256),
        decryption,
        Some(&summary.logical_id),
    )?;
    Ok((summary, unpacked))
}

pub fn berth_vault_patch(
    paths: &BerthPaths,
    vault_id: &str,
    title: Option<&str>,
    description: Option<&str>,
    pinned: Option<bool>,
) -> Result<VaultRecordSummary> {
    // Freeze ONE principal `(central_url, token)` for both the non-E2EE preflight AND the PATCH!
    let (central_url, token, _cache) = berth_resolve_owner_session(paths)?;
    // Never transmit a plaintext title/description over the wire for an E2EE-encrypted snapshot
    // (or for an unknown/concurrently-deleted ID whose encryption state cannot be positively verified)!
    if title.is_some() || description.is_some() {
        let (items, _) = berth_vault_list_with_auth(&central_url, &token, None, None)?;
        let Some(existing) = items.iter().find(|it| it.vault_id == vault_id) else {
            bail!(
                "vault item `{vault_id}` not found in Berth Cloud Vault; refusing to transmit plaintext metadata without positive non-E2EE verification"
            );
        };
        if existing.encrypted {
            bail!(
                "refusing to send plaintext title/description for E2EE-encrypted vault item `{vault_id}` (zero-knowledge metadata cannot be patched in plaintext)"
            );
        }
    }
    let payload = serde_json::to_vec(&serde_json::json!({
        "title": title,
        "description": description,
        "pinned": pinned,
    }))?;
    let url_path = format!("/api/v1/berth/vault/sessions/{}", urlencoding::encode(vault_id));
    let resp = vault_http_request(
        &central_url,
        &token,
        "PATCH",
        &url_path,
        &[("Content-Type", "application/json".to_string())],
        Some(&payload),
        1024 * 1024,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault patch failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    let env: BerthApiEnvelope<VaultRecordSummary> = serde_json::from_slice(&resp.body)?;
    env.data.context("missing patched session data")
}

enum VaultDeleteOutcome {
    Deleted(BerthQuotaInfo, i64, Option<String>),
    NotFound,
    Conflict,
}

fn berth_vault_get_meta_with_auth(
    central_url: &str,
    token: &str,
    vault_id: &str,
) -> Result<Option<VaultRecordSummary>> {
    let url_path = format!(
        "/api/v1/berth/vault/sessions/{}?meta_only=1",
        urlencoding::encode(vault_id)
    );
    let resp = vault_http_request(
        central_url,
        token,
        "GET",
        &url_path,
        &[],
        None,
        1024 * 1024,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status == 404 {
        return Ok(None);
    }
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault metadata lookup failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    let env: BerthApiEnvelope<VaultRecordSummary> = serde_json::from_slice(&resp.body)?;
    Ok(env.data)
}

fn berth_vault_delete_with_auth_outcome(
    central_url: &str,
    token: &str,
    vault_id: &str,
    expected_change_seq: Option<i64>,
) -> Result<VaultDeleteOutcome> {
    let mut url_path = format!("/api/v1/berth/vault/sessions/{}", urlencoding::encode(vault_id));
    if let Some(seq) = expected_change_seq {
        if seq > 0 {
            url_path.push_str(&format!("?expected_change_seq={seq}"));
        }
    }
    let resp = vault_http_request(
        central_url,
        token,
        "DELETE",
        &url_path,
        &[],
        None,
        1024 * 1024,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status == 404 {
        return Ok(VaultDeleteOutcome::NotFound);
    }
    if resp.status == 409 {
        return Ok(VaultDeleteOutcome::Conflict);
    }
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault delete failed (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    #[derive(Deserialize)]
    struct DeletePayload {
        quota: BerthQuotaInfo,
        #[serde(default)]
        change_seq: i64,
        #[serde(default)]
        sha256: Option<String>,
    }
    let env: BerthApiEnvelope<DeletePayload> = serde_json::from_slice(&resp.body)?;
    let data = env.data.context("missing delete quota payload")?;
    Ok(VaultDeleteOutcome::Deleted(
        data.quota,
        data.change_seq,
        data.sha256,
    ))
}

pub fn berth_vault_delete(paths: &BerthPaths, vault_id: &str) -> Result<BerthQuotaInfo> {
    let (central_url, token, _cache) = berth_resolve_owner_session(paths)?;
    match berth_vault_delete_with_auth_outcome(&central_url, &token, vault_id, None)? {
        VaultDeleteOutcome::Deleted(q, _, _) => Ok(q),
        VaultDeleteOutcome::NotFound => bail!("Berth Cloud Vault delete failed (HTTP 404): `{vault_id}` not found"),
        VaultDeleteOutcome::Conflict => bail!("Berth Cloud Vault delete conflict (HTTP 409) for `{vault_id}`"),
    }
}

/// Authoritatively deletes `vault_id` on Berth Cloud AND purges it from the EXACT authenticated
/// owner's local cache partition (propagating any cache-purge error!).
/// - On 200: records a propagated tombstone using the server's authoritative `(sha256, change_seq)`
///   even if the row was not yet cached locally (blocking delayed earlier saves).
/// - On 404: purges the cached row ONLY if its local `change_seq` has NOT advanced past the
///   snapshot observed before the DELETE (so a delayed 404 can NEVER erase a newer cached revival!).
pub fn berth_vault_delete_and_purge(paths: &BerthPaths, vault_id: &str) -> Result<BerthQuotaInfo> {
    let (central_url, token, owner_cache) = berth_resolve_owner_session(paths)?;
    let pre_local_seq: Option<i64> = local_dir_load_index(&owner_cache)
        .ok()
        .and_then(|idx| idx.records.get(vault_id).map(|r| r.change_seq));
    match berth_vault_delete_with_auth_outcome(&central_url, &token, vault_id, None)? {
        VaultDeleteOutcome::Deleted(quota, deleted_seq, deleted_sha) => {
            local_dir_purge_matching_at_seq(
                &owner_cache,
                vault_id,
                deleted_sha.as_deref(),
                deleted_seq,
            )?;
            Ok(quota)
        }
        VaultDeleteOutcome::NotFound => {
            if let Some(observed_seq) = pre_local_seq {
                local_dir_purge_matching_if_seq_at_most(&owner_cache, vault_id, observed_seq)?;
                return berth_vault_quota_with_auth(&central_url, &token);
            }
            bail!("Berth Cloud Vault delete failed (HTTP 404): `{vault_id}` not found");
        }
        VaultDeleteOutcome::Conflict => {
            bail!("Berth Cloud Vault delete conflict (HTTP 409) for `{vault_id}`");
        }
    }
}

// ---------------------------------------------------------------------------
// Backend 2: Local Directory Vault (`local`) — Atomic No-Clobber Objects + Tombstones
// ---------------------------------------------------------------------------

pub fn local_dir_load_index(dir: &Path) -> Result<StoreIndexFile> {
    let idx_path = dir.join(LOCAL_INDEX_FILE);
    if !idx_path.is_file() {
        return Ok(StoreIndexFile {
            schema_version: 1,
            updated_at: Utc::now(),
            last_change_seq: 0,
            records: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            pending_reconcile_vault_ids: BTreeSet::new(),
            pending_reconcile_min_seq: BTreeMap::new(),
            pending_reconcile_gen: BTreeMap::new(),
            reconcile_min_seq_per_id_v2: true,
        });
    }
    let raw = String::from_utf8(read_regular_file_no_symlink(&idx_path)?)?;
    let mut idx: StoreIndexFile = serde_json::from_str(&raw)?;
    validate_store_index(&idx)?;
    // Upgrade migration for pre-R12 (R10) indexes: R10 PushOnly 409 could inflate
    // `pending_reconcile_min_seq[vid]` to the feed-wide `last_change_seq`, causing every
    // subsequent pull to reject a valid server winner whose `change_seq < last_change_seq`.
    // Deterministically clamp any legacy floor on a settled (or absent) tombstone down to
    // per-ID evidence (`source_change_seq + 1`), keep `vid` queued, and bump generation!
    if !idx.reconcile_min_seq_per_id_v2 {
        let legacy_entries: Vec<(String, i64)> = idx
            .pending_reconcile_min_seq
            .iter()
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (vid, old_min) in legacy_entries {
            let matching_ts = idx
                .tombstones
                .get(&vid)
                .or_else(|| idx.tombstones.values().find(|ts| ts.vault_id == vid))
                .cloned();
            match matching_ts {
                Some(ts) if ts.propagated => {
                    let per_id_floor = if ts.source_change_seq > 0 {
                        ts.source_change_seq.saturating_add(1)
                    } else {
                        0
                    };
                    if old_min > per_id_floor {
                        if per_id_floor > 0 {
                            idx.pending_reconcile_min_seq.insert(vid.clone(), per_id_floor);
                        } else {
                            idx.pending_reconcile_min_seq.remove(&vid);
                        }
                        idx.pending_reconcile_vault_ids.insert(vid.clone());
                        let g = idx.pending_reconcile_gen.entry(vid).or_insert(0);
                        *g = g.saturating_add(1);
                    }
                }
                None => {
                    idx.pending_reconcile_min_seq.remove(&vid);
                    idx.pending_reconcile_vault_ids.insert(vid.clone());
                    let g = idx.pending_reconcile_gen.entry(vid).or_insert(0);
                    *g = g.saturating_add(1);
                }
                Some(_) => {}
            }
        }
        idx.reconcile_min_seq_per_id_v2 = true;
    }
    Ok(idx)
}

pub fn local_dir_save_index(dir: &Path, idx: &StoreIndexFile) -> Result<()> {
    validate_store_index(idx)?;
    fs::create_dir_all(dir)?;
    let mut to_save = idx.clone();
    to_save.reconcile_min_seq_per_id_v2 = true;
    let bytes = serde_json::to_vec_pretty(&to_save)?;
    write_private_file_atomic(&dir.join(LOCAL_INDEX_FILE), &bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

pub fn local_dir_put_bundle(
    dir: &Path,
    bundle: &BuiltBundle,
    pinned: bool,
) -> Result<VaultRecordSummary> {
    local_dir_put_bundle_with_redacted(dir, bundle, pinned, true)
}

/// OS-kernel-enforced exclusive lock on `<dir>/.berth-store.lock` using Rust stdlib
/// `File::try_lock()` (zero `unsafe`, atomically released by the kernel on drop or process crash,
/// eliminating all empty-lock, stale-lock-theft, and concurrent-reclaim races).
struct StoreDirLock {
    _file: fs::File,
}

impl StoreDirLock {
    fn acquire(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let lock_path = dir.join(".berth-store.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("open store index lock {}", lock_path.display()))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        bail!("timed out acquiring store index lock {}", lock_path.display());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(e)
                        .with_context(|| format!("lock store index {}", lock_path.display()));
                }
            }
        }
    }
}

fn store_verified_object_bytes(dir: &Path, sha256: &str, bytes: &[u8]) -> Result<()> {
    if !is_valid_sha256_hex(sha256) {
        bail!("invalid bundle sha256 `{sha256}`");
    }
    if sha256_hex(bytes) != sha256 {
        bail!("bundle digest mismatch while storing object {sha256}");
    }
    let objects_dir = dir.join("objects").join(&sha256[..2]);
    fs::create_dir_all(&objects_dir)?;
    let dest = objects_dir.join(format!("{sha256}.bhv1"));
    if dest.exists() {
        let existing = read_regular_file_no_symlink(&dest)?;
        if sha256_hex(&existing) != sha256 {
            bail!("digest integrity conflict on existing object {}", dest.display());
        }
    } else {
        let tmp = objects_dir.join(format!(".tmp-{}", uuid::Uuid::now_v7()));
        write_private_file_atomic(&tmp, bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Err(err) = fs::hard_link(&tmp, &dest) {
            if !dest.exists() {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
        }
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub fn local_dir_put_summary_and_bytes(
    dir: &Path,
    summary: &VaultRecordSummary,
    bytes: &[u8],
) -> Result<()> {
    let _lock = StoreDirLock::acquire(dir)?;
    let mut idx = local_dir_load_index(dir)?;
    // Apply the exact same revision/tombstone guards as Cloud sync Step 4 so a delayed direct
    // save response can NEVER resurrect a newer delete or regress a newer pulled revision!
    if let Some(tkey) = find_tombstone_key(&idx.tombstones, &summary.vault_id, &summary.sha256) {
        if let Some(ts) = idx.tombstones.get(&tkey) {
            if !ts.propagated {
                return Ok(());
            }
            if ts.change_seq > 0 && summary.change_seq <= ts.change_seq {
                return Ok(());
            }
            if ts.change_seq == 0 && summary.change_seq > 0 && summary.updated_at < ts.deleted_at {
                return Ok(());
            }
        }
    }
    if let Some(cur) = idx.records.get(&summary.vault_id) {
        let stale = summary.change_seq < cur.change_seq
            || (summary.change_seq == cur.change_seq && summary.updated_at < cur.updated_at);
        if stale {
            return Ok(());
        }
    }
    // Publish verified blob strictly under the lock AFTER passing the revision check!
    store_verified_object_bytes(dir, &summary.sha256, bytes)?;
    remove_matching_tombstone(&mut idx.tombstones, &summary.vault_id, &summary.sha256);
    // Remove ONLY a temporary non-`vlt_*` placeholder for the same logical session & digest;
    // NEVER delete distinct sibling `vlt_*` records that happen to share identical bundle bytes!
    if summary.vault_id.starts_with("vlt_") {
        idx.records.retain(|k, r| {
            !(k != &summary.vault_id
                && !k.starts_with("vlt_")
                && r.sha256 == summary.sha256
                && r.logical_id == summary.logical_id)
        });
    }
    idx.pending_reconcile_vault_ids.remove(&summary.vault_id);
    idx.records.insert(summary.vault_id.clone(), summary.clone());
    idx.updated_at = Utc::now();
    local_dir_save_index(dir, &idx)?;
    Ok(())
}

pub fn local_dir_put_bundle_with_redacted(
    dir: &Path,
    bundle: &BuiltBundle,
    pinned: bool,
    redacted: bool,
) -> Result<VaultRecordSummary> {
    let _lock = StoreDirLock::acquire(dir)?;
    store_verified_object_bytes(dir, &bundle.sha256, &bundle.bytes)?;

    let mut idx = local_dir_load_index(dir)?;
    let next_rev = idx
        .records
        .values()
        .filter(|r| r.logical_id == bundle.manifest.logical_id)
        .map(|r| r.revision)
        .max()
        .unwrap_or(0)
        + 1;
    let vault_id = format!("loc_{}", &bundle.sha256[..16]);
    let summary = summary_from_bundle(&vault_id, next_rev, bundle, pinned, redacted);
    idx.tombstones.remove(&bundle.sha256);
    idx.records.insert(vault_id.clone(), summary.clone());
    idx.updated_at = Utc::now();
    local_dir_save_index(dir, &idx)?;
    Ok(summary)
}

pub fn local_dir_get_bundle(
    dir: &Path,
    vault_id: &str,
    decryption: &BundleDecryption,
) -> Result<(VaultRecordSummary, UnpackedBundle)> {
    let idx = local_dir_load_index(dir)?;
    let summary = idx
        .records
        .get(vault_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("session `{vault_id}` not found in local store"))?;
    let blob_path = dir
        .join("objects")
        .join(&summary.sha256[..2])
        .join(format!("{}.bhv1", summary.sha256));
    let raw = fs::read(&blob_path)?;
    let unpacked = unpack_bundle(
        &raw,
        Some(&summary.sha256),
        decryption,
        Some(&summary.logical_id),
    )?;
    Ok((summary, unpacked))
}

/// Idempotent local store deletion returning `Ok(true)` if removed, `Ok(false)` if already
/// absent, and propagating any physical unlink or index-save error so retries succeed cleanly.
pub fn local_dir_delete_if_present(dir: &Path, vault_id: &str) -> Result<bool> {
    let _lock = StoreDirLock::acquire(dir)?;
    let mut idx = local_dir_load_index(dir)?;
    let Some(rec) = idx.records.remove(vault_id) else {
        return Ok(false);
    };
    // For local/Git/SFTP digest-addressed records, remove any same-digest alias; for Berth Cloud
    // `vlt_*` records, NEVER remove sibling `vlt_*` records sharing identical bytes!
    if !vault_id.starts_with("vlt_") {
        idx.records.retain(|k, r| k.starts_with("vlt_") || r.sha256 != rec.sha256);
    }
    // Physically unlink the blob FIRST (only if no remaining live record still references it!)
    // before committing index removal so a failed unlink keeps the row discoverable & retryable!
    unlink_blob_if_unreferenced(dir, &idx.records, &rec.sha256, None)?;
    remove_matching_tombstone(&mut idx.tombstones, &rec.vault_id, &rec.sha256);
    let tkey = tombstone_key_for(&rec.vault_id, &rec.sha256);
    idx.tombstones.insert(
        tkey,
        TombstoneEntry {
            vault_id: rec.vault_id.clone(),
            logical_id: rec.logical_id.clone(),
            sha256: rec.sha256.clone(),
            deleted_at: Utc::now(),
            propagated: false,
            change_seq: 0,
            source_change_seq: rec.change_seq,
        },
    );
    idx.pending_reconcile_vault_ids.remove(vault_id);
    idx.updated_at = Utc::now();
    local_dir_save_index(dir, &idx)?;
    Ok(true)
}

pub fn local_dir_delete(dir: &Path, vault_id: &str) -> Result<()> {
    if !local_dir_delete_if_present(dir, vault_id)? {
        bail!("session `{vault_id}` not found in local store");
    }
    Ok(())
}

/// Cache purge after an authoritative Berth Cloud delete (scoped strictly by `vault_id` for
/// `vlt_*` records so sibling cloud records sharing a digest remain intact!).
/// Physically unlinks an unreferenced cached blob BEFORE committing index removal so retries
/// after a transient unlink failure still see the row and complete physical deletion!
pub fn local_dir_purge_matching(dir: &Path, vault_id: &str, sha256_hint: Option<&str>) -> Result<()> {
    local_dir_purge_matching_at_seq(dir, vault_id, sha256_hint, 0)
}

pub fn local_dir_purge_matching_at_seq(
    dir: &Path,
    vault_id: &str,
    sha256_hint: Option<&str>,
    deleted_change_seq: i64,
) -> Result<()> {
    let _lock = StoreDirLock::acquire(dir)?;
    let mut idx = local_dir_load_index(dir)?;
    let removed_sha = idx
        .records
        .get(vault_id)
        .map(|r| r.sha256.clone())
        .or_else(|| sha256_hint.map(ToOwned::to_owned));
    if let Some(sha) = removed_sha {
        if !is_valid_sha256_hex(&sha) {
            bail!("invalid sha256 `{sha}` while purging local cache");
        }
        // Revision guard: a delayed direct-delete purge MUST NOT erase a newer revived record/blob!
        let superseded_by_live = if vault_id.starts_with("vlt_") {
            deleted_change_seq > 0
                && idx
                    .records
                    .get(vault_id)
                    .is_some_and(|r| r.change_seq > deleted_change_seq)
        } else {
            deleted_change_seq > 0
                && idx
                    .records
                    .values()
                    .any(|r| r.sha256 == sha && r.change_seq > deleted_change_seq)
        };
        if superseded_by_live {
            return Ok(());
        }
        let mut remaining_after = idx.records.clone();
        remaining_after.remove(vault_id);
        if !vault_id.starts_with("vlt_") {
            remaining_after.retain(|k, r| k.starts_with("vlt_") || r.sha256 != sha);
        }
        unlink_blob_if_unreferenced(dir, &remaining_after, &sha, None)?;
        idx.records = remaining_after;

        let keep_existing_ts = find_tombstone_key(&idx.tombstones, vault_id, &sha)
            .and_then(|k| idx.tombstones.get(&k))
            .is_some_and(|cur| {
                if !cur.propagated {
                    // Never allow an older (or same-source) server tombstone to erase a newer
                    // local unpropagated delete intent!
                    deleted_change_seq <= cur.source_change_seq
                } else {
                    deleted_change_seq > 0 && cur.change_seq > deleted_change_seq
                }
            });
        if !keep_existing_ts {
            remove_matching_tombstone(&mut idx.tombstones, vault_id, &sha);
            let tkey = tombstone_key_for(vault_id, &sha);
            idx.tombstones.insert(
                tkey,
                TombstoneEntry {
                    vault_id: vault_id.to_string(),
                    logical_id: String::new(),
                    sha256: sha,
                    deleted_at: Utc::now(),
                    propagated: true,
                    change_seq: deleted_change_seq,
                    source_change_seq: 0,
                },
            );
        }
        idx.pending_reconcile_vault_ids.remove(vault_id);
        idx.updated_at = Utc::now();
        local_dir_save_index(dir, &idx)?;
    }
    Ok(())
}

/// Guarded 404 cache purge: under `StoreDirLock`, removes `vault_id` ONLY if the currently
/// cached row has `change_seq <= max_allowed_seq`, preventing a delayed 404 from erasing a newer
/// cached revival or disturbing sibling `vlt_*` rows sharing identical digest bytes!
pub fn local_dir_purge_matching_if_seq_at_most(
    dir: &Path,
    vault_id: &str,
    max_allowed_seq: i64,
) -> Result<()> {
    let _lock = StoreDirLock::acquire(dir)?;
    let mut idx = local_dir_load_index(dir)?;
    let Some(cur) = idx.records.get(vault_id) else {
        return Ok(());
    };
    if cur.change_seq > max_allowed_seq {
        return Ok(());
    }
    let sha = cur.sha256.clone();
    if !is_valid_sha256_hex(&sha) {
        bail!("invalid sha256 `{sha}` while purging local cache");
    }
    if !vault_id.starts_with("vlt_")
        && idx
            .records
            .values()
            .any(|r| r.sha256 == sha && r.change_seq > max_allowed_seq)
    {
        return Ok(());
    }
    let mut remaining_after = idx.records.clone();
    remaining_after.remove(vault_id);
    if !vault_id.starts_with("vlt_") {
        remaining_after.retain(|k, r| k.starts_with("vlt_") || r.sha256 != sha);
    }
    unlink_blob_if_unreferenced(dir, &remaining_after, &sha, None)?;
    idx.records = remaining_after;

    let keep_existing_ts = find_tombstone_key(&idx.tombstones, vault_id, &sha)
        .and_then(|k| idx.tombstones.get(&k))
        .is_some_and(|t| {
            if !t.propagated {
                max_allowed_seq <= t.source_change_seq
            } else {
                max_allowed_seq > 0 && t.change_seq > max_allowed_seq
            }
        });
    if !keep_existing_ts {
        remove_matching_tombstone(&mut idx.tombstones, vault_id, &sha);
        let tkey = tombstone_key_for(vault_id, &sha);
        idx.tombstones.insert(
            tkey,
            TombstoneEntry {
                vault_id: vault_id.to_string(),
                logical_id: String::new(),
                sha256: sha,
                deleted_at: Utc::now(),
                propagated: true,
                change_seq: max_allowed_seq,
                source_change_seq: 0,
            },
        );
    }
    idx.pending_reconcile_vault_ids.remove(vault_id);
    idx.updated_at = Utc::now();
    local_dir_save_index(dir, &idx)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Backend 3: Git / GitHub Remote Sync (`git`) — Hardened Persistent Mirror
// ---------------------------------------------------------------------------

fn hardened_git_cmd(work_dir: &Path, empty_hooks_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(work_dir)
        .arg("-c")
        .arg(format!("core.hooksPath={}", empty_hooks_dir.display()))
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("protocol.allow=never")
        .arg("-c")
        .arg("protocol.https.allow=always")
        .arg("-c")
        .arg("protocol.ssh.allow=always")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env(
            "GIT_SSH_COMMAND",
            "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15",
        );
    cmd
}

pub fn git_mirror_dir_for_backend(
    paths: &BerthPaths,
    store_name: &str,
    backend: &StoreBackendConfig,
) -> Result<PathBuf> {
    validate_store_name(store_name)?;
    let fp = store_backend_fingerprint(backend);
    Ok(paths
        .state_dir
        .join("git-mirrors")
        .join(format!("{store_name}_{fp}")))
}

pub fn git_mirror_dir(paths: &BerthPaths, store_name: &str) -> Result<PathBuf> {
    validate_store_name(store_name)?;
    let suffix = load_store_registry_checked(paths)
        .ok()
        .and_then(|reg| reg.stores.get(store_name).map(|s| store_backend_fingerprint(&s.backend)));
    let dir_name = match suffix {
        Some(fp) => format!("{store_name}_{fp}"),
        None => store_name.to_string(),
    };
    Ok(paths.state_dir.join("git-mirrors").join(dir_name))
}

/// Synchronizes the local mirror of a Git/GitHub vault store:
/// 1. Derives mirror & local cache directly from `(url, branch)` (eliminating `stores.json` TOCTOU!)
/// 2. Pulls remote branch & validates every remote digest (tombstones applied first!)
/// 3. Merges store-partitioned local cache & mirror indexes under `StoreDirLock` respecting `SyncDirection`
/// 4. Commits & fast-forward pushes (never force-pushes!)
pub fn sync_git_store(
    paths: &BerthPaths,
    store_name: &str,
    url: &str,
    branch: &str,
    direction: SyncDirection,
    dry_run: bool,
) -> Result<SyncReport> {
    validate_store_name(store_name)?;
    validate_git_remote_args(url, branch)?;
    let backend = StoreBackendConfig::Git {
        url: url.to_string(),
        branch: branch.to_string(),
    };
    let mirror = git_mirror_dir_for_backend(paths, store_name, &backend)?;
    let hooks = paths.state_dir.join("empty-hooks");
    fs::create_dir_all(&mirror)?;
    fs::create_dir_all(&hooks)?;

    let local_cache = store_cache_root_for_backend(paths, store_name, &backend)?;
    fs::create_dir_all(&local_cache)?;

    if !mirror.join(".git").exists() {
        run_checked(
            hardened_git_cmd(&mirror, &hooks).args(["init", "-q"]),
            "git init",
        )?;
        run_checked(
            hardened_git_cmd(&mirror, &hooks).args(["remote", "add", "origin", url]),
            "git remote add",
        )?;
    } else {
        // Verify configured origin matches store URL (update if store was replaced).
        let out = hardened_git_cmd(&mirror, &hooks)
            .args(["remote", "get-url", "origin"])
            .output()
            .context("check git origin URL")?;
        let current_url = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if current_url != url {
            run_checked(
                hardened_git_cmd(&mirror, &hooks).args(["remote", "set-url", "origin", url]),
                "git remote set-url",
            )?;
        }
    }

    // Distinguish a genuinely absent remote branch from network/auth failure via `ls-remote`!
    let ls_out = hardened_git_cmd(&mirror, &hooks)
        .args(["ls-remote", "--heads", "origin", branch])
        .output()
        .context("run git ls-remote")?;
    if !ls_out.status.success() {
        let stderr = sanitize_url_credentials(String::from_utf8_lossy(&ls_out.stderr).trim());
        bail!(
            "git remote `{}` unreachable or unauthorized during fetch: {}",
            sanitize_url_credentials(url),
            if stderr.is_empty() { "git ls-remote failed".to_string() } else { stderr }
        );
    }
    let remote_exists = !String::from_utf8_lossy(&ls_out.stdout).trim().is_empty();
    if remote_exists {
        run_checked(
            hardened_git_cmd(&mirror, &hooks).args(["fetch", "--depth=1", "origin", branch]),
            "git fetch",
        )?;
        run_checked(
            hardened_git_cmd(&mirror, &hooks).args(["checkout", "-B", branch, "FETCH_HEAD"]),
            "git checkout remote branch",
        )?;
    } else {
        run_checked(
            hardened_git_cmd(&mirror, &hooks).args(["checkout", "-B", branch]),
            "git checkout new branch",
        )?;
    }

    let mut local_idx = local_dir_load_index(&local_cache)?;
    let mut remote_idx = local_dir_load_index(&mirror)?;
    let (pulled, pushed, tombstones_applied) = merge_two_dir_stores_directional(
        &local_cache,
        &mut local_idx,
        &mirror,
        &mut remote_idx,
        direction,
        dry_run,
    )?;

    let should_push = direction != SyncDirection::PullOnly;
    if !dry_run && should_push && (pushed > 0 || tombstones_applied > 0 || !remote_exists) {
        // Ensure binary .gitattributes so git never mangles .bhv1 files.
        let gitattrs = mirror.join(".gitattributes");
        if !gitattrs.exists() {
            fs::write(&gitattrs, "*.bhv1 binary -diff -merge\n")?;
        }
        run_checked(
            hardened_git_cmd(&mirror, &hooks).args(["add", "-A"]),
            "git add",
        )?;
        let diff_clean = hardened_git_cmd(&mirror, &hooks)
            .args(["diff", "--cached", "--quiet"])
            .status()?
            .success();
        if !diff_clean {
            run_checked(
                hardened_git_cmd(&mirror, &hooks)
                    .args([
                        "-c",
                        "user.name=berth-vault",
                        "-c",
                        "user.email=vault@berth.local",
                        "commit",
                        "-m",
                        &format!("berth vault sync (pushed={pushed}, tombstones={tombstones_applied})"),
                    ]),
                "git commit",
            )?;
            run_checked(
                hardened_git_cmd(&mirror, &hooks).args(["push", "origin", branch]),
                "git push (fast-forward only)",
            )?;
        }
    }

    Ok(SyncReport {
        store_name: store_name.to_string(),
        pushed,
        pulled,
        tombstones_applied,
        dry_run,
    })
}

// ---------------------------------------------------------------------------
// Backend 4: OpenSSH SFTP / SCP (`sftp://` & `scp://`) — Zero rclone/sshpass/remote-shell
// ---------------------------------------------------------------------------

fn resolve_sftp_binary() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let sys_sftp = PathBuf::from(r"C:\Windows\System32\OpenSSH\sftp.exe");
        if sys_sftp.is_file() {
            return Ok(sys_sftp);
        }
    }
    which::which("sftp").context("OpenSSH `sftp` binary not found in PATH")
}

fn build_sftp_command(
    sftp_bin: &Path,
    target: &str,
    port: Option<u16>,
    identity_file: Option<&Path>,
    known_hosts_file: &Path,
) -> Command {
    let mut cmd = Command::new(sftp_bin);
    cmd.arg("-b")
        .arg("-")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg("UpdateHostKeys=no")
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts_file.display()));
    if let Some(p) = port {
        cmd.arg("-P").arg(p.to_string());
    }
    if let Some(id) = identity_file {
        cmd.arg("-i").arg(id);
    }
    cmd.arg(target);
    cmd
}

fn run_sftp_batch(
    sftp_bin: &Path,
    target: &str,
    port: Option<u16>,
    identity_file: Option<&Path>,
    known_hosts_file: &Path,
    batch_commands: &str,
) -> Result<String> {
    let mut child = build_sftp_command(sftp_bin, target, port, identity_file, known_hosts_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn OpenSSH sftp")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(batch_commands.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "sftp failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn sync_sftp_store(
    paths: &BerthPaths,
    store_name: &str,
    target: &str,
    port: Option<u16>,
    remote_dir: &str,
    identity_file: Option<&Path>,
    known_hosts_file: Option<&Path>,
    direction: SyncDirection,
    dry_run: bool,
) -> Result<SyncReport> {
    validate_store_name(store_name)?;
    // Re-validate remote_dir against SFTP batch injection characters.
    if remote_dir
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || matches!(b, b'"' | b'\'' | b'\\'))
        || remote_dir.split('/').any(|seg| seg == "..")
    {
        bail!("invalid SFTP remote_dir `{remote_dir}`");
    }
    let sftp_bin = resolve_sftp_binary()?;
    let kh = known_hosts_file
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.state_dir.join("known_hosts"));
    if !kh.is_file() {
        bail!(
            "pinned SSH known_hosts file `{}` not found; run `ssh-keyscan -H <host> >> {}` first to pin the host key",
            kh.display(),
            kh.display()
        );
    }

    let backend = StoreBackendConfig::Sftp {
        target: target.to_string(),
        port,
        remote_dir: remote_dir.to_string(),
        identity_file: identity_file.map(PathBuf::from),
        known_hosts_file: known_hosts_file.map(PathBuf::from),
    };
    let local_cache = store_cache_root_for_backend(paths, store_name, &backend)?;
    fs::create_dir_all(&local_cache)?;
    let tmp = crate::sandbox::create_private_tempdir("berth-sftp-sync-")?;
    let remote_idx_tmp = tmp.path().join(LOCAL_INDEX_FILE);
    let rdir = remote_dir.trim_end_matches('/');

    // 0. Verify remote connectivity & directory existence (fail closed on transport/auth errors!).
    let prep_batch = format!("-mkdir \"{rdir}\"\n-mkdir \"{rdir}/objects\"\nls \"{rdir}\"\n");
    run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &prep_batch)?;

    // Acquire an atomic POSIX directory lock (`mkdir` is atomic on ALL SFTPv3/OpenSSH servers
    // and never silently overwrites an existing lock!) plus an owner token verified before unlock.
    struct SftpRemoteLockGuard<'a> {
        sftp_bin: &'a Path,
        target: &'a str,
        port: Option<u16>,
        identity_file: Option<&'a Path>,
        kh: &'a Path,
        lock_dir_remote: String,
        owner_token: String,
        active: bool,
    }
    impl Drop for SftpRemoteLockGuard<'_> {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            let owner_remote = format!("{}/owner", self.lock_dir_remote);
            // Verify the lock directory still belongs to THIS exact acquisition token before removing!
            if let Ok(td) = tempfile::TempDir::new() {
                let verify_path = td.path().join("owner.txt");
                let get_batch = format!("get \"{owner_remote}\" \"{}\"\n", verify_path.display());
                if run_sftp_batch(
                    self.sftp_bin,
                    self.target,
                    self.port,
                    self.identity_file,
                    self.kh,
                    &get_batch,
                )
                .is_ok()
                {
                    let observed = fs::read_to_string(&verify_path)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    if observed != self.owner_token {
                        return;
                    }
                } else {
                    return;
                }
            } else {
                return;
            }
            let batch = format!(
                "-rm \"{owner_remote}\"\n-rmdir \"{}\"\n",
                self.lock_dir_remote
            );
            let _ = run_sftp_batch(
                self.sftp_bin,
                self.target,
                self.port,
                self.identity_file,
                self.kh,
                &batch,
            );
        }
    }
    let lock_nonce = uuid::Uuid::now_v7();
    let lock_owner_token = format!("{}:{lock_nonce}", std::process::id());
    let mut remote_lock_guard = SftpRemoteLockGuard {
        sftp_bin: &sftp_bin,
        target,
        port,
        identity_file,
        kh: &kh,
        lock_dir_remote: format!("{rdir}/.berth-sftp.lock.d"),
        owner_token: lock_owner_token.clone(),
        active: false,
    };
    if !dry_run && direction != SyncDirection::PullOnly {
        let local_lock_tmp = tmp.path().join("remote-lock-owner.txt");
        fs::write(&local_lock_tmp, format!("{lock_owner_token}\n"))?;
        let mut acquired = false;
        for attempt in 0..8 {
            // `mkdir` fails atomically if `.berth-sftp.lock.d` already exists on ANY SFTP server!
            let mkdir_batch = format!("mkdir \"{}\"\n", remote_lock_guard.lock_dir_remote);
            if run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &mkdir_batch).is_ok() {
                let put_owner_batch = format!(
                    "put \"{}\" \"{}/owner\"\n",
                    local_lock_tmp.display(),
                    remote_lock_guard.lock_dir_remote
                );
                if let Err(err) = run_sftp_batch(
                    &sftp_bin,
                    target,
                    port,
                    identity_file,
                    &kh,
                    &put_owner_batch,
                ) {
                    let _ = run_sftp_batch(
                        &sftp_bin,
                        target,
                        port,
                        identity_file,
                        &kh,
                        &format!("-rmdir \"{}\"\n", remote_lock_guard.lock_dir_remote),
                    );
                    return Err(err.context("write SFTP lock owner token"));
                }
                acquired = true;
                remote_lock_guard.active = true;
                break;
            }
            if attempt < 7 {
                std::thread::sleep(std::time::Duration::from_millis(250 * (attempt as u64 + 1)));
            }
        }
        if !acquired {
            bail!(
                "timed out acquiring remote SFTP store lock `{}` (another writer may be active; if a previous writer crashed, remove that lock directory manually after confirming no sync is running)",
                remote_lock_guard.lock_dir_remote
            );
        }
    }

    // List the remote directory (including hidden files via `-a1` so `.vault-index.json.prev`
    // from an interrupted backup-swap is visible!) and fail closed on ANY transport/auth error.
    let listing_out = run_sftp_batch(
        &sftp_bin,
        target,
        port,
        identity_file,
        &kh,
        &format!("ls -a1 \"{rdir}\"\n"),
    )
    .context("list remote SFTP store directory")?;
    let expected_full = format!("{rdir}/{LOCAL_INDEX_FILE}");
    let backup_name = format!(".{LOCAL_INDEX_FILE}.prev");
    let backup_full = format!("{rdir}/{backup_name}");
    let matches_entry = |line: &str, name: &str, full: &str| {
        let t = line.trim();
        !t.starts_with("sftp>") && (t == name || t == full || t.ends_with(&format!("/{name}")))
    };
    let remote_idx_exists = listing_out
        .lines()
        .any(|line| matches_entry(line, LOCAL_INDEX_FILE, &expected_full));
    let remote_backup_exists = listing_out
        .lines()
        .any(|line| matches_entry(line, &backup_name, &backup_full));

    let mut remote_idx: StoreIndexFile = if remote_idx_exists {
        let get_batch = format!(
            "get \"{rdir}/{LOCAL_INDEX_FILE}\" \"{}\"\n",
            remote_idx_tmp.display()
        );
        run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &get_batch)?;
        let parsed: StoreIndexFile = serde_json::from_str(&fs::read_to_string(&remote_idx_tmp)?)?;
        // P0 SECURITY GATE: validate EVERY remote sha256/vault_id strictly before ANY path or SFTP batch line!
        validate_store_index(&parsed)?;
        parsed
    } else if remote_backup_exists {
        // An earlier fallback swap was interrupted while the live index lived at `.vault-index.json.prev`.
        // NEVER initialize an empty store — reconcile the backup index under the remote lock!
        let fetch_remote_path = if !dry_run && direction != SyncDirection::PullOnly {
            run_sftp_batch(
                &sftp_bin,
                target,
                port,
                identity_file,
                &kh,
                &format!("rename \"{backup_full}\" \"{expected_full}\"\n"),
            )
            .context("recover interrupted SFTP backup index before sync")?;
            expected_full.as_str()
        } else {
            backup_full.as_str()
        };
        let get_batch = format!(
            "get \"{fetch_remote_path}\" \"{}\"\n",
            remote_idx_tmp.display()
        );
        run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &get_batch)?;
        let parsed: StoreIndexFile = serde_json::from_str(&fs::read_to_string(&remote_idx_tmp)?)?;
        validate_store_index(&parsed)?;
        parsed
    } else {
        StoreIndexFile {
            schema_version: 1,
            updated_at: Utc::now(),
            last_change_seq: 0,
            records: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            pending_reconcile_vault_ids: BTreeSet::new(),
            pending_reconcile_min_seq: BTreeMap::new(),
            pending_reconcile_gen: BTreeMap::new(),
            reconcile_min_seq_per_id_v2: true,
        }
    };
    let local_idx = local_dir_load_index(&local_cache)?;

    let mut tombstones_applied = 0usize;
    let mut to_pull = Vec::new();
    let mut to_push = Vec::new();
    let mut new_local_tombstones: Vec<(String, TombstoneEntry)> = Vec::new();

    // 1. Union tombstones respecting SyncDirection (tombstones ALWAYS beat records on BOTH sides!).
    if direction != SyncDirection::PushOnly {
        for (sha, ts) in &remote_idx.tombstones {
            if !local_idx.tombstones.contains_key(sha) {
                new_local_tombstones.push((sha.clone(), ts.clone()));
                tombstones_applied += 1;
            }
        }
    }
    if direction != SyncDirection::PullOnly {
        for (sha, ts) in &local_idx.tombstones {
            if !remote_idx.tombstones.contains_key(sha) {
                remote_idx.tombstones.insert(sha.clone(), ts.clone());
                tombstones_applied += 1;
            }
        }
    }
    remote_idx
        .records
        .retain(|_, r| !remote_idx.tombstones.contains_key(&r.sha256));

    // Check BOTH local AND remote tombstones so PushOnly/PullOnly NEVER resurrects a deleted digest!
    if direction != SyncDirection::PushOnly {
        for (vid, rec) in &remote_idx.records {
            if !local_idx.records.contains_key(vid)
                && !local_idx.tombstones.contains_key(&rec.sha256)
                && !remote_idx.tombstones.contains_key(&rec.sha256)
            {
                to_pull.push(rec.clone());
            }
        }
    }
    if direction != SyncDirection::PullOnly {
        for (vid, rec) in &local_idx.records {
            if !remote_idx.records.contains_key(vid)
                && !remote_idx.tombstones.contains_key(&rec.sha256)
                && !local_idx.tombstones.contains_key(&rec.sha256)
            {
                to_push.push(rec.clone());
            }
        }
    }

    if !dry_run {
        // 2. Pull missing objects from SFTP, verifying SHA-256 on every download.
        let mut pulled_records: Vec<VaultRecordSummary> = Vec::new();
        for rec in &to_pull {
            if !is_valid_sha256_hex(&rec.sha256) {
                bail!("refusing invalid remote sha256 `{}`", rec.sha256);
            }
            let local_obj_dir = local_cache.join("objects").join(&rec.sha256[..2]);
            fs::create_dir_all(&local_obj_dir)?;
            let local_dest = local_obj_dir.join(format!("{}.bhv1", rec.sha256));
            if local_dest.exists() {
                let existing = read_regular_file_no_symlink(&local_dest)?;
                if sha256_hex(&existing) != rec.sha256 {
                    bail!("local cache object SHA-256 mismatch for {}", rec.vault_id);
                }
            } else {
                let stage = tmp.path().join(format!("pull-{}.bhv1", rec.sha256));
                let batch = format!(
                    "get \"{rdir}/objects/{}/{}.bhv1\" \"{}\"\n",
                    &rec.sha256[..2],
                    rec.sha256,
                    stage.display()
                );
                run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &batch)?;
                let bytes = fs::read(&stage)?;
                if sha256_hex(&bytes) != rec.sha256 {
                    bail!("SFTP downloaded object SHA-256 mismatch for {}", rec.vault_id);
                }
                write_private_file_atomic(&local_dest, &bytes)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            pulled_records.push(rec.clone());
        }

        // 3. Push missing objects from a private temp file written directly from verified bytes
        //    (zero pathname TOCTOU!) and verify remote object digest if target already existed!
        let mut pushed_actual = 0usize;
        for rec in &to_push {
            if !is_valid_sha256_hex(&rec.sha256) {
                bail!("refusing invalid local sha256 `{}`", rec.sha256);
            }
            let local_src = local_cache
                .join("objects")
                .join(&rec.sha256[..2])
                .join(format!("{}.bhv1", rec.sha256));
            let local_bytes = read_regular_file_no_symlink(&local_src).with_context(|| {
                format!(
                    "missing local object {} required for SFTP push of {}",
                    local_src.display(),
                    rec.vault_id
                )
            })?;
            if sha256_hex(&local_bytes) != rec.sha256 {
                bail!("local object SHA-256 corrupted for {}", rec.vault_id);
            }
            let push_stage = tmp.path().join(format!("push-{}.bhv1", rec.sha256));
            write_private_file_atomic(&push_stage, &local_bytes)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let prefix = &rec.sha256[..2];
            let remote_tmp = format!("{rdir}/objects/{prefix}/.tmp-{}.bhv1", uuid::Uuid::now_v7());
            let remote_final = format!("{rdir}/objects/{prefix}/{}.bhv1", rec.sha256);
            let strict_batch = format!(
                "-mkdir \"{rdir}/objects/{prefix}\"\nput \"{}\" \"{remote_tmp}\"\nrename \"{remote_tmp}\" \"{remote_final}\"\n",
                push_stage.display()
            );
            if run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &strict_batch).is_err() {
                // Cleanup temp upload and verify existing remote object matches exact SHA-256!
                let _ = run_sftp_batch(
                    &sftp_bin,
                    target,
                    port,
                    identity_file,
                    &kh,
                    &format!("-rm \"{remote_tmp}\"\n"),
                );
                let verify_dl = tmp.path().join(format!("verify-{}.bhv1", rec.sha256));
                run_sftp_batch(
                    &sftp_bin,
                    target,
                    port,
                    identity_file,
                    &kh,
                    &format!("get \"{remote_final}\" \"{}\"\n", verify_dl.display()),
                )?;
                let existing_remote = fs::read(&verify_dl)?;
                if sha256_hex(&existing_remote) != rec.sha256 {
                    bail!(
                        "existing remote SFTP object `{remote_final}` failed SHA-256 integrity check"
                    );
                }
            }
            remote_idx.records.insert(rec.vault_id.clone(), rec.clone());
            pushed_actual += 1;
        }

        // 4. Commit local index via lock-protected reload-and-merge so concurrent `bh save` is NEVER lost!
        if direction != SyncDirection::PushOnly || !new_local_tombstones.is_empty() {
            let _lock = StoreDirLock::acquire(&local_cache)?;
            let mut fresh = local_dir_load_index(&local_cache)?;
            for (sha, ts) in new_local_tombstones {
                fresh.tombstones.entry(sha).or_insert(ts);
            }
            fresh
                .records
                .retain(|_, r| !fresh.tombstones.contains_key(&r.sha256));
            for rec in pulled_records {
                if !fresh.tombstones.contains_key(&rec.sha256) {
                    fresh.records.insert(rec.vault_id.clone(), rec);
                }
            }
            fresh.updated_at = Utc::now();
            local_dir_save_index(&local_cache, &fresh)?;
        }

        if direction != SyncDirection::PullOnly && (pushed_actual > 0 || tombstones_applied > 0) {
            remote_idx.updated_at = Utc::now();
            let push_idx_tmp = tmp.path().join("push-index.json");
            crate::sandbox::write_private_file_0600(
                &push_idx_tmp,
                &serde_json::to_vec_pretty(&remote_idx)?,
            )?;
            let remote_idx_stage = format!("{rdir}/.tmp-index-{}.json", uuid::Uuid::now_v7());
            // Step A: Upload staged index FIRST and verify upload succeeded BEFORE touching the
            // live remote index — a failed `put` must NEVER enter backup-swap!
            let stage_put_batch = format!(
                "put \"{}\" \"{remote_idx_stage}\"\n",
                push_idx_tmp.display()
            );
            run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &stage_put_batch)
                .context("upload staged remote SFTP index")?;
            // Step B: Protected by remote `.berth-sftp.lock.d`: atomically install staged index,
            // falling back to backup-swap ONLY if `rename` failed after verified upload.
            let rename_batch = format!(
                "rename \"{remote_idx_stage}\" \"{rdir}/{LOCAL_INDEX_FILE}\"\n"
            );
            if run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &rename_batch).is_err() {
                let backup = format!("{rdir}/.{LOCAL_INDEX_FILE}.prev");
                let swap_batch = format!(
                    "-rm \"{backup}\"\nrename \"{rdir}/{LOCAL_INDEX_FILE}\" \"{backup}\"\nrename \"{remote_idx_stage}\" \"{rdir}/{LOCAL_INDEX_FILE}\"\n-rm \"{backup}\"\n"
                );
                if let Err(swap_err) =
                    run_sftp_batch(&sftp_bin, target, port, identity_file, &kh, &swap_batch)
                {
                    let _ = run_sftp_batch(
                        &sftp_bin,
                        target,
                        port,
                        identity_file,
                        &kh,
                        &format!(
                            "-rename \"{backup}\" \"{rdir}/{LOCAL_INDEX_FILE}\"\n-rm \"{remote_idx_stage}\"\n"
                        ),
                    );
                    return Err(swap_err.context("swap staged remote SFTP index into place"));
                }
            }
        }
    }
    drop(remote_lock_guard);

    Ok(SyncReport {
        store_name: store_name.to_string(),
        pushed: to_push.len(),
        pulled: to_pull.len(),
        tombstones_applied,
        dry_run,
    })
}

// ---------------------------------------------------------------------------
// Unified Multi-Backend Sync Dispatcher
// ---------------------------------------------------------------------------

pub fn sync_store(
    paths: &BerthPaths,
    store_name_override: Option<&str>,
    direction: SyncDirection,
    dry_run: bool,
) -> Result<SyncReport> {
    let reg = load_store_registry_checked(paths)?;
    let target_name = store_name_override.unwrap_or(&reg.active_store);
    let store = reg
        .stores
        .get(target_name)
        .ok_or_else(|| anyhow::anyhow!("unknown store `{target_name}` (run `bh store` to list stores)"))?;

    match &store.backend {
        StoreBackendConfig::Berth => sync_berth_cloud(paths, target_name, direction, dry_run),
        StoreBackendConfig::Local { path } => {
            let local_cache = store_cache_root_for_backend(paths, target_name, &store.backend)?;
            fs::create_dir_all(&local_cache)?;
            fs::create_dir_all(path)?;
            let mut a = local_dir_load_index(&local_cache)?;
            let mut b = local_dir_load_index(path)?;
            let (pulled, pushed, tombstones_applied) = merge_two_dir_stores_directional(
                &local_cache,
                &mut a,
                path,
                &mut b,
                direction,
                dry_run,
            )?;
            Ok(SyncReport {
                store_name: target_name.to_string(),
                pushed,
                pulled,
                tombstones_applied,
                dry_run,
            })
        }
        StoreBackendConfig::Git { url, branch } => {
            sync_git_store(paths, target_name, url, branch, direction, dry_run)
        }
        StoreBackendConfig::Sftp {
            target,
            port,
            remote_dir,
            identity_file,
            known_hosts_file,
        } => sync_sftp_store(
            paths,
            target_name,
            target,
            *port,
            remote_dir,
            identity_file.as_deref(),
            known_hosts_file.as_deref(),
            direction,
            dry_run,
        ),
    }
}

fn berth_vault_list_changes_with_auth(
    central_url: &str,
    token: &str,
    since_seq: i64,
    limit: usize,
) -> Result<(Vec<VaultRecordSummary>, i64)> {
    let path = format!("/api/v1/berth/vault/changes?since={since_seq}&limit={limit}");
    let resp = vault_http_request(central_url, token, "GET", &path, &[], None, 8 * 1024 * 1024)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if resp.status != 200 {
        bail!(
            "Berth Cloud Vault changes error (HTTP {}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    #[derive(Deserialize)]
    struct ChangesPayload {
        items: Vec<VaultRecordSummary>,
        next_seq: i64,
    }
    let env: BerthApiEnvelope<ChangesPayload> = serde_json::from_slice(&resp.body)?;
    if env.code != 0 {
        bail!("Berth Cloud Vault changes error: {}", env.message);
    }
    let data = env.data.context("missing changes payload")?;
    Ok((data.items, data.next_seq))
}

fn sync_berth_cloud(
    paths: &BerthPaths,
    store_name: &str,
    direction: SyncDirection,
    dry_run: bool,
) -> Result<SyncReport> {
    // Bind ONE immutable `(central_url, token, local_cache)` for the entire sync so stale-JWT
    // degradation can NEVER mix another owner's remote items into the wrong cache partition!
    let (central_url, token, local_cache) = berth_resolve_owner_session(paths)?;
    fs::create_dir_all(&local_cache)?;
    let local_idx = local_dir_load_index(&local_cache)?;

    let mut pulled = 0usize;
    let mut pushed = 0usize;
    let mut tombstones_applied = 0usize;

    // 1. Paginate `/api/v1/berth/vault/changes?since=<cursor>` to full convergence (live + tombstones).
    //    All Berth Cloud identity tracking is keyed strictly by `vault_id` (while physical `.bhv1`
    //    blob storage remains content-addressed & ref-counted by `sha256`) so distinct logical
    //    records sharing identical bytes NEVER clobber or unlink each other!
    let sync_tmp = crate::sandbox::create_private_tempdir("berth-cloud-sync-")?;
    let snap_last_change_seq = local_idx.last_change_seq;
    let snap_reconcile_min_seq = local_idx.pending_reconcile_min_seq.clone();
    let snap_reconcile_gen = local_idx.pending_reconcile_gen.clone();
    let mut cursor = local_idx.last_change_seq;
    // `(logical_id, sha256)` pairs already live on the server, used solely to avoid duplicating
    // offline `loc_*` uploads in Step 3.
    let mut remote_live_logical_shas: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    // Keyed by `vault_id` -> max remote tombstone `change_seq` observed in Step 1.
    let mut remote_tombstone_seqs: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();
    let mut pending_remote_tombstones: Vec<TombstoneEntry> = Vec::new();
    let mut pending_pulled_records: Vec<VaultRecordSummary> = Vec::new();
    let mut staged_pulled_blobs: std::collections::HashMap<String, PathBuf> =
        std::collections::HashMap::new();
    // Keyed by `vault_id` -> prior propagated tombstone `(deleted_at, change_seq)` revived by server.
    let mut revived_prior_tombstones: std::collections::HashMap<String, (DateTime<Utc>, i64)> =
        std::collections::HashMap::new();
    // Keyed by `vault_id` -> live server record deferred in Step 1 solely because of an
    // unpropagated local delete; if Step 2 hits 409 Conflict (or a later Pull runs after PushOnly),
    // we reconcile & install the winning revision!
    let mut deferred_live_records: std::collections::HashMap<String, VaultRecordSummary> =
        std::collections::HashMap::new();
    // Vault IDs -> minimum observed winner `change_seq` that MUST be persisted in
    // `fresh.pending_reconcile_vault_ids` / `pending_reconcile_min_seq` if not installed or
    // deleted during this sync (closing PullOnly -> PushOnly -> PullOnly missed-winner & stale-pull races).
    let mut deferred_reconcile_targets: BTreeMap<String, i64> = BTreeMap::new();
    // `(vault_id, confirmed_seq, is_not_found_404)` entries confirmed absent/deleted or already
    // up-to-date on the server outside `pending_pulled_records`/`pending_remote_tombstones`.
    // Under `StoreDirLock`, cleared ONLY if the observed minimum revision & generation match!
    let mut reconciled_confirmed_clear: Vec<(String, i64, bool)> = Vec::new();
    // Keyed by `vault_id` -> `(sha256, snapshot_deleted_at, snapshot_source_seq, server_delete_seq)`
    // so Step 4 ONLY settles the exact intent observed at sync start!
    let mut propagated_tombstone_intents: std::collections::HashMap<
        String,
        (String, DateTime<Utc>, i64, i64),
    > = std::collections::HashMap::new();
    // Keyed by `vault_id` -> `(sha256, snapshot_deleted_at, snapshot_source_seq)` for intents
    // defeated by HTTP 409 Conflict (or legacy `source_change_seq == 0` live-winner preservation).
    let mut conflicted_tombstone_intents: std::collections::HashMap<
        String,
        (String, DateTime<Utc>, i64),
    > = std::collections::HashMap::new();
    // `(old_local_id, server_summary, staged_verified_blob_path)` so Step 4 publishes/verifies the
    // uploaded blob INSIDE StoreDirLock atomically with the winning index row!
    let mut uploaded_replacements: Vec<(String, VaultRecordSummary, PathBuf)> = Vec::new();

    loop {
        let (page, next_seq) = berth_vault_list_changes_with_auth(&central_url, &token, cursor, 200)?;
        if page.is_empty() {
            break;
        }
        for item in &page {
            if !is_safe_vault_id(&item.vault_id) {
                bail!("invalid vault_id `{}` from Berth Cloud Vault", item.vault_id);
            }
            if !is_valid_sha256_hex(&item.sha256) {
                bail!("invalid sha256 `{}` from Berth Cloud Vault", item.sha256);
            }
            if let Some(del_at) = item.deleted_at {
                let tsha = item
                    .tombstone_sha256
                    .clone()
                    .unwrap_or_else(|| item.sha256.clone());
                if !is_valid_sha256_hex(&tsha) {
                    bail!("invalid tombstone sha256 `{tsha}` from Berth Cloud Vault");
                }
                deferred_live_records.remove(&item.vault_id);
                deferred_reconcile_targets.remove(&item.vault_id);
                let prev_seq = remote_tombstone_seqs
                    .entry(item.vault_id.clone())
                    .or_insert(0);
                *prev_seq = (*prev_seq).max(item.change_seq);

                let local_ts = find_tombstone_key(&local_idx.tombstones, &item.vault_id, &tsha)
                    .and_then(|k| local_idx.tombstones.get(&k));
                // Only an authoritative server tombstone strictly newer than the revision targeted
                // by a local unpropagated delete intent may satisfy that intent!
                if let Some(local_ts) = local_ts.filter(|ts| !ts.propagated) {
                    if item.change_seq > local_ts.source_change_seq {
                        let entry = propagated_tombstone_intents
                            .entry(item.vault_id.clone())
                            .or_insert((
                                local_ts.sha256.clone(),
                                local_ts.deleted_at,
                                local_ts.source_change_seq,
                                0,
                            ));
                        entry.3 = entry.3.max(item.change_seq);
                    }
                }
                if direction != SyncDirection::PushOnly {
                    let had_local = local_idx.records.contains_key(&item.vault_id)
                        || local_ts.is_none();
                    if had_local {
                        tombstones_applied += 1;
                    }
                    if !dry_run {
                        pending_remote_tombstones.push(TombstoneEntry {
                            vault_id: item.vault_id.clone(),
                            logical_id: item.logical_id.clone(),
                            sha256: tsha,
                            deleted_at: del_at,
                            propagated: true,
                            change_seq: item.change_seq,
                            source_change_seq: 0,
                        });
                    }
                }
            } else {
                remote_tombstone_seqs.remove(&item.vault_id);
                remote_live_logical_shas.insert((item.logical_id.clone(), item.sha256.clone()));
                let local_ts =
                    find_tombstone_key(&local_idx.tombstones, &item.vault_id, &item.sha256)
                        .and_then(|k| local_idx.tombstones.get(&k));
                let blocked_by_local_delete = local_ts.is_some_and(|ts| !ts.propagated);
                if blocked_by_local_delete {
                    let replace = deferred_live_records
                        .get(&item.vault_id)
                        .is_none_or(|cur| item.change_seq >= cur.change_seq);
                    if replace {
                        deferred_live_records.insert(item.vault_id.clone(), item.clone());
                    }
                    let min_entry = deferred_reconcile_targets
                        .entry(item.vault_id.clone())
                        .or_insert(0);
                    *min_entry = (*min_entry).max(item.change_seq);
                }
                let revived_by_server = local_ts.is_some_and(|ts| {
                    ts.propagated && (ts.change_seq == 0 || item.change_seq > ts.change_seq)
                });
                if revived_by_server {
                    if let Some(ts) = local_ts {
                        revived_prior_tombstones
                            .insert(item.vault_id.clone(), (ts.deleted_at, ts.change_seq));
                    }
                }
                if direction != SyncDirection::PushOnly
                    && !blocked_by_local_delete
                    && (local_ts.is_none() || revived_by_server)
                {
                    let blob_path = local_cache
                        .join("objects")
                        .join(&item.sha256[..2])
                        .join(format!("{}.bhv1", item.sha256));
                    let had_local_blob = blob_path.is_file();
                    let existing_same = local_idx.records.get(&item.vault_id);
                    let meta_changed = existing_same.is_none_or(|cur| {
                        cur.title != item.title
                            || cur.pinned != item.pinned
                            || cur.description != item.description
                            || cur.updated_at != item.updated_at
                            || cur.change_seq != item.change_seq
                    });
                    if !had_local_blob || meta_changed || revived_by_server {
                        if !had_local_blob || existing_same.is_none() {
                            pulled += 1;
                        }
                        if !dry_run {
                            if !staged_pulled_blobs.contains_key(&item.sha256) {
                                let staged_path = sync_tmp.path().join(format!("{}.bhv1", item.sha256));
                                let local_copy_ok = read_regular_file_no_symlink(&blob_path)
                                    .ok()
                                    .filter(|b| sha256_hex(b) == item.sha256);
                                let verified_bytes = if let Some(existing_bytes) = local_copy_ok {
                                    existing_bytes
                                } else {
                                    let (dl_summary, raw_bytes) = berth_vault_download_raw_with_auth(
                                        &central_url,
                                        &token,
                                        &item.vault_id,
                                    )?;
                                    if dl_summary.sha256 != item.sha256 {
                                        bail!(
                                            "Berth Cloud Vault feed/download sha256 mismatch for `{}` (feed={}, download={})",
                                            item.vault_id,
                                            item.sha256,
                                            dl_summary.sha256
                                        );
                                    }
                                    raw_bytes
                                };
                                write_private_file_atomic(&staged_path, &verified_bytes)
                                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                                staged_pulled_blobs.insert(item.sha256.clone(), staged_path);
                            }
                            pending_pulled_records.push(item.clone());
                        }
                    }
                }
            }
        }
        if next_seq <= cursor {
            break;
        }
        cursor = next_seq;
        if page.len() < 200 {
            break;
        }
    }

    // 2. Propagate ONLY unpropagated offline `vlt_*` tombstones not already satisfied by a newer
    //    server tombstone in Step 1. NEVER send an unconditional DELETE:
    //    - If `source_change_seq > 0`: pass `?expected_change_seq=source_change_seq`.
    //    - If `source_change_seq == 0` (legacy tombstone with no observed revision): check server
    //      metadata; if already absent -> `NotFound`, if live -> ALWAYS preserve the live server
    //      winner as `Conflict` (NEVER adopt the live revival's `change_seq` to delete it!).
    if direction != SyncDirection::PullOnly {
        for ts in local_idx.tombstones.values() {
            let already_satisfied = propagated_tombstone_intents.contains_key(&ts.vault_id)
                || remote_tombstone_seqs
                    .get(&ts.vault_id)
                    .is_some_and(|&seq| seq > ts.source_change_seq);
            let needs_delete =
                ts.vault_id.starts_with("vlt_") && !ts.propagated && !already_satisfied;
            if needs_delete {
                tombstones_applied += 1;
                if !dry_run {
                    let outcome = if ts.source_change_seq > 0 {
                        berth_vault_delete_with_auth_outcome(
                            &central_url,
                            &token,
                            &ts.vault_id,
                            Some(ts.source_change_seq),
                        )
                    } else {
                        let live_meta = match deferred_live_records.get(&ts.vault_id).cloned() {
                            Some(m) => Some(m),
                            None => berth_vault_get_meta_with_auth(&central_url, &token, &ts.vault_id)?,
                        };
                        match live_meta {
                            None => Ok(VaultDeleteOutcome::NotFound),
                            Some(meta) => {
                                deferred_live_records.insert(ts.vault_id.clone(), meta);
                                Ok(VaultDeleteOutcome::Conflict)
                            }
                        }
                    };
                    match outcome {
                        Ok(VaultDeleteOutcome::Deleted(_, new_seq, _)) => {
                            let entry = propagated_tombstone_intents
                                .entry(ts.vault_id.clone())
                                .or_insert((
                                    ts.sha256.clone(),
                                    ts.deleted_at,
                                    ts.source_change_seq,
                                    0,
                                ));
                            entry.3 = entry.3.max(new_seq);
                            deferred_reconcile_targets.remove(&ts.vault_id);
                            reconciled_confirmed_clear.push((ts.vault_id.clone(), new_seq, false));
                        }
                        Ok(VaultDeleteOutcome::NotFound) => {
                            propagated_tombstone_intents
                                .entry(ts.vault_id.clone())
                                .or_insert((
                                    ts.sha256.clone(),
                                    ts.deleted_at,
                                    ts.source_change_seq,
                                    0,
                                ));
                            deferred_reconcile_targets.remove(&ts.vault_id);
                            reconciled_confirmed_clear
                                .push((ts.vault_id.clone(), ts.source_change_seq, true));
                        }
                        Ok(VaultDeleteOutcome::Conflict) => {
                            // Server revived/updated past this stale offline delete intent!
                            conflicted_tombstone_intents.insert(
                                ts.vault_id.clone(),
                                (ts.sha256.clone(), ts.deleted_at, ts.source_change_seq),
                            );
                            if direction != SyncDirection::PushOnly {
                                let (winner_summary, raw_bytes) =
                                    berth_vault_download_raw_with_auth(
                                        &central_url,
                                        &token,
                                        &ts.vault_id,
                                    )?;
                                if !is_valid_sha256_hex(&winner_summary.sha256) {
                                    bail!(
                                        "invalid sha256 `{}` from Berth Cloud Vault on 409 recovery",
                                        winner_summary.sha256
                                    );
                                }
                                let staged_path = sync_tmp
                                    .path()
                                    .join(format!("{}.bhv1", winner_summary.sha256));
                                write_private_file_atomic(&staged_path, &raw_bytes)
                                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                                staged_pulled_blobs
                                    .insert(winner_summary.sha256.clone(), staged_path);
                                pending_pulled_records.push(winner_summary);
                                deferred_reconcile_targets.remove(&ts.vault_id);
                                pulled += 1;
                            } else {
                                // PushOnly: persist durable reconciliation state with minimum winner
                                // revision strictly > source_change_seq (and >= last_change_seq under lock)
                                // so an older concurrent pull can NEVER install a stale revision or erase
                                // the pending reconcile!
                                let min_entry = deferred_reconcile_targets
                                    .entry(ts.vault_id.clone())
                                    .or_insert(0);
                                let observed = deferred_live_records
                                    .get(&ts.vault_id)
                                    .map(|r| r.change_seq)
                                    .unwrap_or(0);
                                *min_entry = (*min_entry)
                                    .max(observed)
                                    .max(ts.source_change_seq.saturating_add(1));
                            }
                        }
                        Err(err) => {
                            return Err(err.context(format!(
                                "failed to propagate local tombstone `{}` to Berth Cloud Vault",
                                ts.vault_id
                            )));
                        }
                    }
                }
            }
        }
    }

    // 2b. Reconcile any durably deferred `pending_reconcile_vault_ids` (from an earlier PullOnly
    //     deferral or PushOnly 409 conflict) whenever pulling is permitted!
    if direction != SyncDirection::PushOnly {
        for vid in &local_idx.pending_reconcile_vault_ids {
            if !vid.starts_with("vlt_") {
                reconciled_confirmed_clear.push((vid.clone(), i64::MAX, false));
                continue;
            }
            // If STILL blocked by an unpropagated local delete intent that wasn't settled in Step 2,
            // keep it pending until a push settles or defeats the intent.
            let still_blocked = local_idx
                .tombstones
                .values()
                .any(|ts| {
                    ts.vault_id == *vid
                        && !ts.propagated
                        && !propagated_tombstone_intents.contains_key(vid)
                        && !conflicted_tombstone_intents.contains_key(vid)
                });
            if still_blocked {
                continue;
            }
            // Already staged for Step 4 locked installation/tombstone application; clearing of
            // `pending_reconcile_vault_ids` happens strictly INSIDE Step 4 only if applied!
            if pending_pulled_records.iter().any(|r| r.vault_id == *vid)
                || pending_remote_tombstones.iter().any(|t| t.vault_id == *vid)
            {
                continue;
            }
            match berth_vault_get_meta_with_auth(&central_url, &token, vid)? {
                None => {
                    // Record 404 strictly as a snapshot-freshness-guarded clear (NOT using
                    // feed-wide cursor!) so any concurrent conflict/deferral/cursor advance
                    // prevents a stale 404 from dropping pending reconciliation.
                    reconciled_confirmed_clear.push((vid.clone(), 0, true));
                }
                Some(meta) if meta.deleted_at.is_some() => {
                    let tsha = meta
                        .tombstone_sha256
                        .clone()
                        .unwrap_or_else(|| meta.sha256.clone());
                    if !is_valid_sha256_hex(&tsha) {
                        bail!("invalid tombstone sha256 `{tsha}` during pending reconcile");
                    }
                    tombstones_applied += 1;
                    if !dry_run {
                        pending_remote_tombstones.push(TombstoneEntry {
                            vault_id: meta.vault_id.clone(),
                            logical_id: meta.logical_id.clone(),
                            sha256: tsha,
                            deleted_at: meta.deleted_at.unwrap_or_else(Utc::now),
                            propagated: true,
                            change_seq: meta.change_seq,
                            source_change_seq: 0,
                        });
                    }
                }
                Some(meta) => {
                    if !is_valid_sha256_hex(&meta.sha256) {
                        bail!("invalid sha256 `{}` during pending reconcile", meta.sha256);
                    }
                    let existing_up_to_date = local_idx
                        .records
                        .get(vid)
                        .is_some_and(|cur| cur.change_seq >= meta.change_seq && cur.sha256 == meta.sha256);
                    let blob_path = local_cache
                        .join("objects")
                        .join(&meta.sha256[..2])
                        .join(format!("{}.bhv1", meta.sha256));
                    if existing_up_to_date && blob_path.is_file() {
                        reconciled_confirmed_clear.push((vid.clone(), meta.change_seq, false));
                    } else {
                        pulled += 1;
                        if !dry_run {
                            let (winner_summary, raw_bytes) =
                                berth_vault_download_raw_with_auth(&central_url, &token, vid)?;
                            if !is_valid_sha256_hex(&winner_summary.sha256) {
                                bail!(
                                    "invalid sha256 `{}` from Berth Cloud Vault on pending reconcile",
                                    winner_summary.sha256
                                );
                            }
                            let staged_path = sync_tmp
                                .path()
                                .join(format!("{}.bhv1", winner_summary.sha256));
                            write_private_file_atomic(&staged_path, &raw_bytes)
                                .map_err(|e| anyhow::anyhow!("{e}"))?;
                            staged_pulled_blobs
                                .insert(winner_summary.sha256.clone(), staged_path);
                            pending_pulled_records.push(winner_summary);
                        }
                    }
                }
            }
        }
    }

    // 3. Push local unsynced (`loc_*`) cached bundles belonging to THIS Berth store partition
    //    that are missing in cloud.
    if direction != SyncDirection::PullOnly {
        let mut live_remote_pairs = remote_live_logical_shas;
        for rec in local_idx.records.values() {
            if rec.vault_id.starts_with("vlt_") {
                live_remote_pairs.insert((rec.logical_id.clone(), rec.sha256.clone()));
            }
        }
        for rec in local_idx.records.values() {
            if rec.vault_id.starts_with("vlt_")
                || live_remote_pairs.contains(&(rec.logical_id.clone(), rec.sha256.clone()))
                || find_tombstone_key(&local_idx.tombstones, &rec.vault_id, &rec.sha256).is_some()
            {
                continue;
            }
            let blob_path = local_cache
                .join("objects")
                .join(&rec.sha256[..2])
                .join(format!("{}.bhv1", rec.sha256));
            if !blob_path.is_file() {
                continue;
            }
            pushed += 1;
            if !dry_run {
                let bytes = read_regular_file_no_symlink(&blob_path)?;
                if sha256_hex(&bytes) != rec.sha256 {
                    bail!("corrupted local cached bundle {}", blob_path.display());
                }
                let sealed_meta = rec
                    .sealed_meta_b64
                    .as_deref()
                    .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok());
                let built = BuiltBundle {
                    manifest: BundleManifest {
                        schema_version: 1,
                        bundle_id: rec.vault_id.clone(),
                        logical_id: rec.logical_id.clone(),
                        created_at: rec.updated_at,
                        producer_version: env!("CARGO_PKG_VERSION").into(),
                        producer_os: std::env::consts::OS.into(),
                        producer_arch: std::env::consts::ARCH.into(),
                        provider: rec.provider.clone(),
                        source_session_id: rec.source_session_id.clone(),
                        origin: "sync".into(),
                        title: rec.title.clone(),
                        description: rec.description.clone(),
                        workspace_hint: rec.workspace_hint.clone(),
                        git_repo: rec.git_repo.clone(),
                        git_branch: rec.git_branch.clone(),
                        tags: rec.tags.clone(),
                        message_count: rec.message_count.max(0) as usize,
                        files: vec![],
                        redaction: crate::redact::RedactionReport::new(),
                    },
                    bytes: bytes.clone(),
                    raw_bytes: rec.raw_bytes.max(0) as u64,
                    stored_bytes: rec.stored_bytes.max(0) as u64,
                    sha256: rec.sha256.clone(),
                    encoding: rec.encoding.clone(),
                    encrypted: rec.encrypted,
                    sealed_meta,
                };
                let (uploaded, _) = berth_vault_upload_with_auth(
                    &central_url,
                    &token,
                    &built,
                    rec.pinned,
                    rec.redacted,
                )?;
                let staged_upload_path = sync_tmp
                    .path()
                    .join(format!("upload-{}.bhv1", uploaded.sha256));
                write_private_file_atomic(&staged_upload_path, &bytes)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                uploaded_replacements.push((rec.vault_id.clone(), uploaded, staged_upload_path));
            }
        }
    }

    // 4. Commit all deltas under `StoreDirLock` via reload-and-merge ordered strictly by
    //    `vault_id`, `(change_seq, updated_at)`, and exact per-intent identity so delayed
    //    tombstones, 409 conflicts, sibling shared-digest records, or directional syncs NEVER
    //    lose a live winner, drop a newer local delete, or leave missing blobs!
    if !dry_run {
        let _lock = StoreDirLock::acquire(&local_cache)?;
        let mut fresh = local_dir_load_index(&local_cache)?;
        if direction != SyncDirection::PushOnly {
            fresh.last_change_seq = fresh.last_change_seq.max(cursor);
        }
        for ts in pending_remote_tombstones {
            let tsha = ts.sha256.clone();
            if !is_valid_sha256_hex(&tsha) {
                bail!("invalid tombstone sha256 `{tsha}` during cache commit");
            }
            // Generation gate FIRST: never let an earlier-generation tombstone response delete
            // a live record, unlink its blob, or clear pending reconciliation after a concurrent
            // conflict, deferral, or R11->R12 floor migration!
            let fresh_gen = fresh
                .pending_reconcile_gen
                .get(&ts.vault_id)
                .copied()
                .unwrap_or(0);
            let snap_gen = snap_reconcile_gen
                .get(&ts.vault_id)
                .copied()
                .unwrap_or(0);
            if fresh_gen != snap_gen {
                let already_newer_live = fresh
                    .records
                    .get(&ts.vault_id)
                    .is_some_and(|r| r.change_seq > ts.change_seq);
                let already_newer_ts = find_tombstone_key(&fresh.tombstones, &ts.vault_id, &tsha)
                    .and_then(|k| fresh.tombstones.get(&k))
                    .is_some_and(|cur| cur.change_seq >= ts.change_seq);
                if ts.change_seq > 0 && !already_newer_live && !already_newer_ts {
                    fresh.pending_reconcile_vault_ids.insert(ts.vault_id.clone());
                    let min_entry = fresh
                        .pending_reconcile_min_seq
                        .entry(ts.vault_id.clone())
                        .or_insert(0);
                    *min_entry = (*min_entry).max(ts.change_seq);
                    let gen_entry = fresh
                        .pending_reconcile_gen
                        .entry(ts.vault_id.clone())
                        .or_insert(0);
                    *gen_entry = gen_entry.saturating_add(1);
                }
                continue;
            }
            // Revision floor gate BEFORE removing any live record, unlinking any blob, or
            // clearing pending reconciliation!
            let required_min = fresh
                .pending_reconcile_min_seq
                .get(&ts.vault_id)
                .copied()
                .unwrap_or(0);
            if required_min > 0 && ts.change_seq < required_min {
                continue;
            }
            let superseded_by_live = fresh
                .records
                .get(&ts.vault_id)
                .is_some_and(|r| r.change_seq > ts.change_seq);
            if superseded_by_live {
                continue;
            }
            let keep_existing_ts = find_tombstone_key(&fresh.tombstones, &ts.vault_id, &tsha)
                .and_then(|k| fresh.tombstones.get(&k))
                .is_some_and(|cur| {
                    if !cur.propagated {
                        // NEVER let an older (or same-source) server tombstone overwrite a newer
                        // unpropagated local delete intent!
                        ts.change_seq <= cur.source_change_seq
                    } else {
                        cur.change_seq > ts.change_seq
                    }
                });
            let mut remaining_after = fresh.records.clone();
            remaining_after.remove(&ts.vault_id);
            unlink_blob_if_unreferenced(&local_cache, &remaining_after, &tsha, None)?;
            fresh.records = remaining_after;
            if !keep_existing_ts {
                remove_matching_tombstone(&mut fresh.tombstones, &ts.vault_id, &tsha);
                let tkey = tombstone_key_for(&ts.vault_id, &tsha);
                fresh.tombstones.insert(tkey, ts.clone());
                fresh.pending_reconcile_vault_ids.remove(&ts.vault_id);
                fresh.pending_reconcile_min_seq.remove(&ts.vault_id);
            }
        }
        for (vid, (sha, snap_del_at, snap_src_seq, server_seq)) in &propagated_tombstone_intents {
            if let Some(tkey) = find_tombstone_key(&fresh.tombstones, vid, sha) {
                if let Some(ts) = fresh.tombstones.get_mut(&tkey) {
                    if ts.deleted_at == *snap_del_at && ts.source_change_seq == *snap_src_seq {
                        ts.propagated = true;
                        if *server_seq > ts.change_seq {
                            ts.change_seq = *server_seq;
                        }
                    }
                }
            }
        }
        for (vid, (sha, snap_del_at, snap_src_seq)) in &conflicted_tombstone_intents {
            if let Some(tkey) = find_tombstone_key(&fresh.tombstones, vid, sha) {
                let matches_defeated = fresh.tombstones.get(&tkey).is_some_and(|ts| {
                    !ts.propagated
                        && ts.deleted_at == *snap_del_at
                        && ts.source_change_seq == *snap_src_seq
                });
                if matches_defeated {
                    if direction != SyncDirection::PushOnly {
                        remove_matching_tombstone(&mut fresh.tombstones, vid, sha);
                    } else if let Some(ts) = fresh.tombstones.get_mut(&tkey) {
                        // PushOnly: settle the defeated intent at `source_change_seq` while
                        // raising `pending_reconcile_min_seq[vid]` strictly by per-ID evidence
                        // (`source_change_seq + 1`, NEVER the feed-wide `fresh.last_change_seq`
                        // which may have advanced past `vid`'s winner due to unrelated records!)
                        // and bumping `pending_reconcile_gen[vid]` so pre-conflict pull snapshots
                        // cannot erase the pending reconciliation!
                        ts.propagated = true;
                        ts.change_seq = ts.source_change_seq;
                        let floor = ts.source_change_seq.saturating_add(1);
                        let min_entry = fresh
                            .pending_reconcile_min_seq
                            .entry(vid.clone())
                            .or_insert(0);
                        *min_entry = (*min_entry).max(floor);
                        let gen_entry = fresh
                            .pending_reconcile_gen
                            .entry(vid.clone())
                            .or_insert(0);
                        *gen_entry = gen_entry.saturating_add(1);
                        fresh.pending_reconcile_vault_ids.insert(vid.clone());
                    }
                }
            }
        }
        for item in pending_pulled_records {
            // Never let a pull from an earlier reconciliation generation (e.g. an overlapping
            // pull started before an R11->R12 index migration or a concurrent 409/deferral)
            // install a locally stale record, remove a tombstone, or clear pending reconciliation!
            let fresh_gen = fresh
                .pending_reconcile_gen
                .get(&item.vault_id)
                .copied()
                .unwrap_or(0);
            let snap_gen = snap_reconcile_gen
                .get(&item.vault_id)
                .copied()
                .unwrap_or(0);
            if fresh_gen != snap_gen {
                // If this pull is advancing `fresh.last_change_seq` past an unsatisfied newer
                // server revision (e.g. concurrent reconciler installed rev 11 and cleared the
                // queue while we fetched rev 12 from the feed), preserve a pending by-ID retry
                // so the next pull ALWAYS converges to rev 12 instead of stalling at rev 11!
                let unsatisfied_newer = item.change_seq > 0
                    && fresh
                        .records
                        .get(&item.vault_id)
                        .is_none_or(|cur| item.change_seq > cur.change_seq);
                if unsatisfied_newer {
                    fresh
                        .pending_reconcile_vault_ids
                        .insert(item.vault_id.clone());
                    // Also raise `pending_reconcile_min_seq` to the observed newer revision
                    // AND bump `pending_reconcile_gen` so a concurrent by-ID confirmation of
                    // an older revision (e.g. rev 11) can NEVER clear our retry for rev 12!
                    let min_entry = fresh
                        .pending_reconcile_min_seq
                        .entry(item.vault_id.clone())
                        .or_insert(0);
                    *min_entry = (*min_entry).max(item.change_seq);
                    let gen_entry = fresh
                        .pending_reconcile_gen
                        .entry(item.vault_id.clone())
                        .or_insert(0);
                    *gen_entry = gen_entry.saturating_add(1);
                }
                continue;
            }
            // Require the staged item to satisfy any pending minimum observed winner revision!
            // If an older pull staged rev 10 while a newer pull/conflict already required rev >= 11,
            // refuse to install rev 10 AND preserve `pending_reconcile_*`!
            let required_min = fresh
                .pending_reconcile_min_seq
                .get(&item.vault_id)
                .copied()
                .unwrap_or(0);
            if required_min > 0 && item.change_seq < required_min {
                continue;
            }
            let tkey_opt = find_tombstone_key(&fresh.tombstones, &item.vault_id, &item.sha256);
            let blocked = match tkey_opt.as_deref().and_then(|k| fresh.tombstones.get(k)) {
                Some(ts) if !ts.propagated => true,
                Some(ts) => {
                    let same_prior = revived_prior_tombstones
                        .get(&item.vault_id)
                        .is_some_and(|&(d, s)| d == ts.deleted_at && s == ts.change_seq);
                    let newer_seq = item.change_seq > 0 && item.change_seq > ts.change_seq;
                    if same_prior || newer_seq {
                        remove_matching_tombstone(&mut fresh.tombstones, &item.vault_id, &item.sha256);
                        false
                    } else {
                        true
                    }
                }
                None => false,
            };
            if !blocked {
                let should_apply = fresh.records.get(&item.vault_id).is_none_or(|cur| {
                    item.change_seq > cur.change_seq
                        || (item.change_seq == cur.change_seq && item.updated_at >= cur.updated_at)
                });
                if should_apply {
                    if let Some(staged_path) = staged_pulled_blobs.get(&item.sha256) {
                        let staged_bytes = read_regular_file_no_symlink(staged_path)?;
                        store_verified_object_bytes(&local_cache, &item.sha256, &staged_bytes)?;
                    } else {
                        let blob_path = local_cache
                            .join("objects")
                            .join(&item.sha256[..2])
                            .join(format!("{}.bhv1", item.sha256));
                        if !blob_path.is_file() {
                            bail!(
                                "cached blob missing under lock while committing `{}`; retry sync",
                                item.vault_id
                            );
                        }
                    }
                    // NEVER delete sibling `vlt_*` rows sharing `item.sha256`; only remove a
                    // temporary non-`vlt_*` placeholder for the same logical session & digest.
                    fresh.records.retain(|k, r| {
                        !(k != &item.vault_id
                            && !k.starts_with("vlt_")
                            && r.sha256 == item.sha256
                            && r.logical_id == item.logical_id)
                    });
                    // Clear pending reconciliation ONLY if no newer conflict/deferral bumped
                    // `pending_reconcile_gen` after this pull took its snapshot!
                    let fresh_gen = fresh
                        .pending_reconcile_gen
                        .get(&item.vault_id)
                        .copied()
                        .unwrap_or(0);
                    let snap_gen = snap_reconcile_gen
                        .get(&item.vault_id)
                        .copied()
                        .unwrap_or(0);
                    if fresh_gen == snap_gen {
                        fresh.pending_reconcile_vault_ids.remove(&item.vault_id);
                        fresh.pending_reconcile_min_seq.remove(&item.vault_id);
                    }
                    fresh.records.insert(item.vault_id.clone(), item);
                } else if let Some(cur) = fresh.records.get(&item.vault_id) {
                    // Already up-to-date in `fresh.records`; clear pending reconciliation ONLY if
                    // its revision satisfies `required_min`, no newer conflict/deferral bumped
                    // `pending_reconcile_gen`, AND its physical `.bhv1` blob exists!
                    let fresh_gen = fresh
                        .pending_reconcile_gen
                        .get(&item.vault_id)
                        .copied()
                        .unwrap_or(0);
                    let snap_gen = snap_reconcile_gen
                        .get(&item.vault_id)
                        .copied()
                        .unwrap_or(0);
                    let cur_blob = local_cache
                        .join("objects")
                        .join(&cur.sha256[..2])
                        .join(format!("{}.bhv1", cur.sha256));
                    if fresh_gen == snap_gen && cur.change_seq >= required_min && cur_blob.is_file() {
                        fresh.pending_reconcile_vault_ids.remove(&item.vault_id);
                        fresh.pending_reconcile_min_seq.remove(&item.vault_id);
                    }
                }
            }
        }
        for (old_id, uploaded, staged_upload_path) in uploaded_replacements {
            let tkey_opt = find_tombstone_key(&fresh.tombstones, &uploaded.vault_id, &uploaded.sha256);
            let blocked = match tkey_opt.as_deref().and_then(|k| fresh.tombstones.get(k)) {
                Some(ts) if !ts.propagated => true,
                Some(ts) => {
                    let revived = uploaded.change_seq > ts.change_seq
                        && (ts.change_seq > 0 || uploaded.updated_at >= ts.deleted_at);
                    if revived {
                        remove_matching_tombstone(
                            &mut fresh.tombstones,
                            &uploaded.vault_id,
                            &uploaded.sha256,
                        );
                        false
                    } else {
                        true
                    }
                }
                None => false,
            };
            if !blocked {
                let required_min = fresh
                    .pending_reconcile_min_seq
                    .get(&uploaded.vault_id)
                    .copied()
                    .unwrap_or(0);
                let should_apply = uploaded.change_seq >= required_min
                    && fresh.records.get(&uploaded.vault_id).is_none_or(|cur| {
                        uploaded.change_seq > cur.change_seq
                            || (uploaded.change_seq == cur.change_seq
                                && uploaded.updated_at >= cur.updated_at)
                    });
                if should_apply {
                    let staged_bytes = read_regular_file_no_symlink(&staged_upload_path)?;
                    store_verified_object_bytes(&local_cache, &uploaded.sha256, &staged_bytes)?;
                    fresh.records.remove(&old_id);
                    fresh.pending_reconcile_vault_ids.remove(&uploaded.vault_id);
                    fresh.pending_reconcile_min_seq.remove(&uploaded.vault_id);
                    fresh.records.insert(uploaded.vault_id.clone(), uploaded);
                } else if old_id != uploaded.vault_id {
                    fresh.records.remove(&old_id);
                }
            }
        }
        for (vid, confirmed_seq, is_not_found_404) in reconciled_confirmed_clear {
            let required_min = fresh
                .pending_reconcile_min_seq
                .get(&vid)
                .copied()
                .unwrap_or(0);
            let fresh_gen = fresh
                .pending_reconcile_gen
                .get(&vid)
                .copied()
                .unwrap_or(0);
            let snap_gen = snap_reconcile_gen.get(&vid).copied().unwrap_or(0);
            let snap_min = snap_reconcile_min_seq.get(&vid).copied().unwrap_or(0);
            let blocked_by_newer_state = fresh.tombstones.values().any(|ts| {
                ts.vault_id == vid
                    && (!ts.propagated || (!is_not_found_404 && ts.change_seq > confirmed_seq))
            }) || fresh
                .records
                .get(&vid)
                .is_some_and(|r| is_not_found_404 || r.change_seq > confirmed_seq);
            let safe_to_clear = if is_not_found_404 {
                !blocked_by_newer_state
                    && fresh_gen == snap_gen
                    && required_min == snap_min
                    && snap_last_change_seq >= fresh.last_change_seq
            } else {
                !blocked_by_newer_state && confirmed_seq >= required_min
            };
            if safe_to_clear {
                fresh.pending_reconcile_vault_ids.remove(&vid);
                fresh.pending_reconcile_min_seq.remove(&vid);
            }
        }
        for (vid, min_seq) in deferred_reconcile_targets {
            fresh.pending_reconcile_vault_ids.insert(vid.clone());
            let min_entry = fresh.pending_reconcile_min_seq.entry(vid.clone()).or_insert(0);
            *min_entry = (*min_entry).max(min_seq);
            let gen_entry = fresh.pending_reconcile_gen.entry(vid).or_insert(0);
            *gen_entry = gen_entry.saturating_add(1);
        }
        fresh.updated_at = Utc::now();
        local_dir_save_index(&local_cache, &fresh)?;
    }

    Ok(SyncReport {
        store_name: store_name.to_string(),
        pushed,
        pulled,
        tombstones_applied,
        dry_run,
    })
}

#[cfg(test)]
fn merge_two_dir_stores(
    local_dir: &Path,
    local_idx: &mut StoreIndexFile,
    remote_dir: &Path,
    remote_idx: &mut StoreIndexFile,
    dry_run: bool,
) -> Result<(usize, usize, usize)> {
    merge_two_dir_stores_directional(
        local_dir,
        local_idx,
        remote_dir,
        remote_idx,
        SyncDirection::Both,
        dry_run,
    )
}

fn merge_two_dir_stores_directional(
    local_dir: &Path,
    local_idx: &mut StoreIndexFile,
    remote_dir: &Path,
    remote_idx: &mut StoreIndexFile,
    direction: SyncDirection,
    dry_run: bool,
) -> Result<(usize, usize, usize)> {
    // Acquire `StoreDirLock`s in deterministic canonical order when mutating, and reload fresh
    // indexes INSIDE the locks so concurrent `bh save` / `bh delete` writes can NEVER be lost!
    let mut _locks: Vec<StoreDirLock> = Vec::new();
    if !dry_run {
        fs::create_dir_all(local_dir)?;
        fs::create_dir_all(remote_dir)?;
        let c_local = fs::canonicalize(local_dir).unwrap_or_else(|_| local_dir.to_path_buf());
        let c_remote = fs::canonicalize(remote_dir).unwrap_or_else(|_| remote_dir.to_path_buf());
        if c_local == c_remote {
            _locks.push(StoreDirLock::acquire(local_dir)?);
        } else if c_local < c_remote {
            _locks.push(StoreDirLock::acquire(local_dir)?);
            _locks.push(StoreDirLock::acquire(remote_dir)?);
        } else {
            _locks.push(StoreDirLock::acquire(remote_dir)?);
            _locks.push(StoreDirLock::acquire(local_dir)?);
        }
        *local_idx = local_dir_load_index(local_dir)?;
        *remote_idx = local_dir_load_index(remote_dir)?;
    }

    validate_store_index(local_idx)?;
    validate_store_index(remote_idx)?;
    let mut tombstones_applied = 0usize;
    if direction != SyncDirection::PushOnly {
        for (sha, ts) in remote_idx.tombstones.clone() {
            if !local_idx.tombstones.contains_key(&sha) {
                local_idx.tombstones.insert(sha, ts);
                tombstones_applied += 1;
            }
        }
    }
    if direction != SyncDirection::PullOnly {
        for (sha, ts) in local_idx.tombstones.clone() {
            if !remote_idx.tombstones.contains_key(&sha) {
                remote_idx.tombstones.insert(sha, ts);
                tombstones_applied += 1;
            }
        }
    }
    local_idx
        .records
        .retain(|_, r| !local_idx.tombstones.contains_key(&r.sha256));
    remote_idx
        .records
        .retain(|_, r| !remote_idx.tombstones.contains_key(&r.sha256));

    let mut pulled = 0usize;
    let mut pushed = 0usize;

    if direction != SyncDirection::PushOnly {
        for (vid, rec) in remote_idx.records.clone() {
            if !local_idx.records.contains_key(&vid)
                && !local_idx.tombstones.contains_key(&rec.sha256)
                && !remote_idx.tombstones.contains_key(&rec.sha256)
            {
                pulled += 1;
                if !dry_run {
                    copy_verified_object(remote_dir, local_dir, &rec.sha256)?;
                    local_idx.records.insert(vid, rec);
                }
            }
        }
    }
    if direction != SyncDirection::PullOnly {
        for (vid, rec) in local_idx.records.clone() {
            if !remote_idx.records.contains_key(&vid)
                && !remote_idx.tombstones.contains_key(&rec.sha256)
                && !local_idx.tombstones.contains_key(&rec.sha256)
            {
                pushed += 1;
                if !dry_run {
                    copy_verified_object(local_dir, remote_dir, &rec.sha256)?;
                    remote_idx.records.insert(vid, rec);
                }
            }
        }
    }

    if !dry_run {
        if direction != SyncDirection::PushOnly || tombstones_applied > 0 {
            local_idx.updated_at = Utc::now();
            local_dir_save_index(local_dir, local_idx)?;
        }
        if direction != SyncDirection::PullOnly || tombstones_applied > 0 {
            remote_idx.updated_at = Utc::now();
            local_dir_save_index(remote_dir, remote_idx)?;
        }
    }

    Ok((pulled, pushed, tombstones_applied))
}

fn copy_verified_object(src_root: &Path, dst_root: &Path, sha: &str) -> Result<()> {
    if !is_valid_sha256_hex(sha) {
        bail!("invalid object sha256 `{sha}`");
    }
    let rel = Path::new("objects").join(&sha[..2]).join(format!("{sha}.bhv1"));
    let src = src_root.join(&rel);
    let dst = dst_root.join(&rel);
    if dst.exists() {
        let existing = read_regular_file_no_symlink(&dst)?;
        if sha256_hex(&existing) != sha {
            bail!(
                "corrupted destination object {} (SHA-256 mismatch)",
                dst.display()
            );
        }
        return Ok(());
    }
    let bytes = read_regular_file_no_symlink(&src).with_context(|| {
        format!(
            "missing required source object {} for digest {sha}",
            src.display()
        )
    })?;
    if sha256_hex(&bytes) != sha {
        bail!("corrupted object {} (SHA-256 mismatch)", src.display());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    write_private_file_atomic(&dst, &bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// High-level helper: resolves target store and its `encrypt_by_default` policy FIRST,
/// packages a native session file with default secret redaction, zstd compression, and
/// optional `age` E2EE (with opaque E2EE `logical_id`), caches in THAT store's partition,
/// and uploads/syncs to the target store.
#[allow(clippy::too_many_arguments)]
pub fn save_session_file_to_store(
    paths: &BerthPaths,
    berth_cfg: Option<&BerthConfig>,
    provider: &str,
    session_id: &str,
    origin: &str,
    source_file: &Path,
    title: &str,
    description: &str,
    workspace_hint: &str,
    git_branch: &str,
    message_count: usize,
    encrypt: bool,
    passphrase: Option<&str>,
    no_redact: bool,
    store_override: Option<&str>,
    pinned: bool,
) -> Result<(VaultRecordSummary, Option<BerthQuotaInfo>, BuiltBundle)> {
    save_session_file_to_store_anchored(
        paths,
        berth_cfg,
        provider,
        session_id,
        origin,
        source_file,
        None,
        title,
        description,
        workspace_hint,
        git_branch,
        message_count,
        encrypt,
        passphrase,
        no_redact,
        store_override,
        pinned,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_session_file_to_store_anchored(
    paths: &BerthPaths,
    berth_cfg: Option<&BerthConfig>,
    provider: &str,
    session_id: &str,
    origin: &str,
    source_file: &Path,
    cage_home_anchor: Option<&Path>,
    title: &str,
    description: &str,
    workspace_hint: &str,
    git_branch: &str,
    message_count: usize,
    encrypt: bool,
    passphrase: Option<&str>,
    no_redact: bool,
    store_override: Option<&str>,
    pinned: bool,
) -> Result<(VaultRecordSummary, Option<BerthQuotaInfo>, BuiltBundle)> {
    // 1. Resolve destination store & effective encryption policy FIRST (fixes CLI ignoring store default!).
    let reg = load_store_registry_checked(paths)?;
    let active_name = store_override.unwrap_or(&reg.active_store).to_string();
    let store = reg
        .stores
        .get(&active_name)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("unknown store `{active_name}`"))?;
    let effective_encrypt = encrypt || passphrase.is_some() || store.encrypt_by_default;

    // 2. Read source file safely: when saving from a writable cage, pin every directory & leaf
    //    under `cage_home_anchor` via kernel `dir_fd` (`O_DIRECTORY|O_NOFOLLOW` + `O_NOFOLLOW`)!
    let bytes = if let Some(anchor) = cage_home_anchor {
        crate::sandbox::read_regular_file_under_anchor(
            anchor,
            source_file,
            crate::bundle::MAX_BUNDLE_UNCOMPRESSED_BYTES,
        )
        .with_context(|| format!("read pinned cage session file {}", source_file.display()))?
    } else {
        read_regular_file_no_symlink(source_file)
            .with_context(|| format!("read session file {}", source_file.display()))?
    };
    let rel_name = source_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("session.jsonl");
    let rel_path = match provider {
        "codex" => format!("sessions/imported/{rel_name}"),
        "claude-code" => format!("projects/imported/{rel_name}"),
        "grok" => format!("sessions/imported/{session_id}/updates.jsonl"),
        _ => format!("native/{rel_name}"),
    };

    // 3. When E2EE is active, use an opaque outer `logical_id` so the native session ID is never leaked!
    let logical_id = if effective_encrypt {
        let digest = sha256_hex(format!("berth-e2ee-v1:{provider}:{session_id}").as_bytes());
        format!("e2ee_{}", &digest[..24])
    } else {
        format!("{provider}:{session_id}")
    };

    let manifest = BundleManifest {
        schema_version: 1,
        bundle_id: String::new(),
        logical_id,
        created_at: Utc::now(),
        producer_version: env!("CARGO_PKG_VERSION").to_string(),
        producer_os: std::env::consts::OS.to_string(),
        producer_arch: std::env::consts::ARCH.to_string(),
        provider: provider.to_string(),
        source_session_id: session_id.to_string(),
        origin: origin.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        workspace_hint: workspace_hint.to_string(),
        git_repo: String::new(),
        git_branch: git_branch.to_string(),
        tags: vec![],
        message_count,
        files: vec![],
        redaction: crate::redact::RedactionReport::new(),
    };

    let redacted = !no_redact;
    let redactor = if no_redact {
        None
    } else {
        Some(Redactor::from_runtime_environment(berth_cfg))
    };

    let encryption = if effective_encrypt {
        if let Some(pass) = passphrase {
            BundleEncryption::Passphrase(pass.to_string())
        } else {
            let id_path = default_age_identity_path(paths);
            let recipient = ensure_age_identity(&id_path)?;
            BundleEncryption::X25519Recipient(recipient)
        }
    } else {
        BundleEncryption::None
    };

    let built = build_bundle(
        manifest,
        vec![BundleInputFile {
            role: "transcript".to_string(),
            rel_path,
            bytes,
        }],
        redactor.as_ref(),
        &encryption,
        9,
    )?;

    // 4. Stage strictly into THIS store's isolated cache partition (never polluting other stores!).
    match &store.backend {
        StoreBackendConfig::Berth => {
            let (central_url, token, owner_cache) = berth_resolve_owner_session(paths)?;
            let (summary, quota) =
                berth_vault_upload_with_auth(&central_url, &token, &built, pinned, redacted)?;
            // Mirror uploaded bundle into THIS EXACT authenticated owner's cache partition under its
            // authoritative server `vlt_*` ID — propagating any write error cleanly!
            local_dir_put_summary_and_bytes(&owner_cache, &summary, &built.bytes)?;
            Ok((summary, Some(quota), built))
        }
        StoreBackendConfig::Local { path } => {
            let store_cache = store_cache_root_for_backend(paths, &store.name, &store.backend)?;
            let _ = local_dir_put_bundle_with_redacted(&store_cache, &built, pinned, redacted)?;
            let summary = local_dir_put_bundle_with_redacted(path, &built, pinned, redacted)?;
            Ok((summary, None, built))
        }
        StoreBackendConfig::Git { url, branch } => {
            let store_cache = store_cache_root_for_backend(paths, &store.name, &store.backend)?;
            // Stage ONCE into store_cache, then let sync_git_store copy -> commit -> push to origin!
            let summary = local_dir_put_bundle_with_redacted(&store_cache, &built, pinned, redacted)?;
            let _ = sync_git_store(
                paths,
                &store.name,
                url,
                branch,
                SyncDirection::PushOnly,
                false,
            )?;
            Ok((summary, None, built))
        }
        StoreBackendConfig::Sftp {
            target,
            port,
            remote_dir,
            identity_file,
            known_hosts_file,
        } => {
            let store_cache = store_cache_root_for_backend(paths, &store.name, &store.backend)?;
            let summary = local_dir_put_bundle_with_redacted(&store_cache, &built, pinned, redacted)?;
            let _ = sync_sftp_store(
                paths,
                &store.name,
                target,
                *port,
                remote_dir,
                identity_file.as_deref(),
                known_hosts_file.as_deref(),
                SyncDirection::PushOnly,
                false,
            )?;
            Ok((summary, None, built))
        }
    }
}

fn summary_from_bundle(
    vault_id: &str,
    revision: i32,
    bundle: &BuiltBundle,
    pinned: bool,
    redacted: bool,
) -> VaultRecordSummary {
    let sealed_meta_b64 = bundle
        .sealed_meta
        .as_ref()
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b));
    VaultRecordSummary {
        vault_id: vault_id.to_string(),
        logical_id: bundle.manifest.logical_id.clone(),
        revision,
        provider: bundle.manifest.provider.clone(),
        source_session_id: if bundle.encrypted {
            String::new()
        } else {
            bundle.manifest.source_session_id.clone()
        },
        title: if bundle.encrypted {
            "[encrypted]".to_string()
        } else {
            bundle.manifest.title.clone()
        },
        description: if bundle.encrypted {
            String::new()
        } else {
            bundle.manifest.description.clone()
        },
        workspace_hint: if bundle.encrypted {
            String::new()
        } else {
            bundle.manifest.workspace_hint.clone()
        },
        git_repo: if bundle.encrypted {
            String::new()
        } else {
            bundle.manifest.git_repo.clone()
        },
        git_branch: if bundle.encrypted {
            String::new()
        } else {
            bundle.manifest.git_branch.clone()
        },
        tags: if bundle.encrypted {
            vec![]
        } else {
            bundle.manifest.tags.clone()
        },
        message_count: bundle.manifest.message_count as i32,
        raw_bytes: bundle.raw_bytes as i64,
        stored_bytes: bundle.stored_bytes as i64,
        sha256: bundle.sha256.clone(),
        encoding: bundle.encoding.clone(),
        encrypted: bundle.encrypted,
        redacted,
        redacted_count: bundle.manifest.redaction.total_redactions as i32,
        pinned,
        updated_at: Utc::now(),
        deleted_at: None,
        tombstone_sha256: None,
        change_seq: 0,
        sealed_meta_b64,
    }
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<()> {
    let out = cmd.output().with_context(|| format!("spawn {label}"))?;
    if !out.status.success() {
        let stderr = sanitize_url_credentials(String::from_utf8_lossy(&out.stderr).trim());
        bail!("{label} failed ({}): {stderr}", out.status);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_git_and_sftp_urls_strictly() {
        assert!(validate_git_remote_args("https://github.com/user/vault.git", "main").is_ok());
        assert!(validate_git_remote_args("git@github.com:user/vault.git", "berth-vault").is_ok());
        assert!(validate_git_remote_args("-oProxyCommand=evil", "main").is_err());
        assert!(validate_git_remote_args("ext::sh -c id", "main").is_err());
        assert!(validate_git_remote_args("file:///etc/passwd", "main").is_err());

        let (t, p, d) = parse_sftp_url("sftp://alice@example.com:2222/srv/vault").unwrap();
        assert_eq!(t, "alice@example.com");
        assert_eq!(p, Some(2222));
        assert_eq!(d, "/srv/vault");

        let (t2, p2, d2) = parse_sftp_url("scp://alice@example.com/srv/vault").unwrap();
        assert_eq!(t2, "alice@example.com");
        assert_eq!(p2, None);
        assert_eq!(d2, "/srv/vault");

        // Embedded password forbidden.
        assert!(parse_sftp_url("sftp://alice:secret@example.com/srv/vault").is_err());

        // P0 SFTP batch injection guard: malicious sha256 in remote index.json must fail closed!
        let mut bad_idx = StoreIndexFile::default();
        bad_idx.records.insert(
            "vlt_evil".into(),
            VaultRecordSummary {
                vault_id: "vlt_evil".into(),
                logical_id: "e2ee_1234".into(),
                revision: 1,
                provider: "claude-code".into(),
                source_session_id: String::new(),
                title: String::new(),
                description: String::new(),
                workspace_hint: String::new(),
                git_repo: String::new(),
                git_branch: String::new(),
                tags: vec![],
                message_count: 1,
                raw_bytes: 10,
                stored_bytes: 10,
                sha256: "aaaa\" ; !id #\nget /etc/passwd".into(),
                encoding: "zstd".into(),
                encrypted: false,
                redacted: true,
                redacted_count: 0,
                pinned: false,
                updated_at: Utc::now(),
                deleted_at: None,
                tombstone_sha256: None,
                change_seq: 0,
                sealed_meta_b64: None,
            },
        );
        assert!(validate_store_index(&bad_idx).is_err());
        assert!(validate_store_name("../evil").is_err());
        assert!(validate_store_name("backup_1").is_ok());
    }

    #[test]
    fn local_store_sync_respects_tombstones_and_no_clobber() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let built = build_bundle(
            BundleManifest {
                schema_version: 1,
                bundle_id: String::new(),
                logical_id: "claude-code:s1".into(),
                created_at: Utc::now(),
                producer_version: "2.3.0".into(),
                producer_os: "linux".into(),
                producer_arch: "x86_64".into(),
                provider: "claude-code".into(),
                source_session_id: "s1".into(),
                origin: "host".into(),
                title: "Auth refactor".into(),
                description: String::new(),
                workspace_hint: "/work/app".into(),
                git_repo: String::new(),
                git_branch: "main".into(),
                tags: vec![],
                message_count: 2,
                files: vec![],
                redaction: crate::redact::RedactionReport::new(),
            },
            vec![BundleInputFile {
                role: "transcript".into(),
                rel_path: "projects/work/s1.jsonl".into(),
                bytes: b"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hi\"}}\n".to_vec(),
            }],
            None,
            &BundleEncryption::None,
            3,
        )
        .unwrap();

        let rec = local_dir_put_bundle(dir_a.path(), &built, false).unwrap();
        let mut idx_a = local_dir_load_index(dir_a.path()).unwrap();
        let mut idx_b = local_dir_load_index(dir_b.path()).unwrap();
        let (pulled, pushed, tombs) =
            merge_two_dir_stores(dir_a.path(), &mut idx_a, dir_b.path(), &mut idx_b, false).unwrap();
        assert_eq!((pulled, pushed, tombs), (0, 1, 0));
        assert!(idx_b.records.contains_key(&rec.vault_id));

        // Delete on B -> tombstone propagates to A on next sync and never resurrects!
        local_dir_delete(dir_b.path(), &rec.vault_id).unwrap();
        let mut idx_a2 = local_dir_load_index(dir_a.path()).unwrap();
        let mut idx_b2 = local_dir_load_index(dir_b.path()).unwrap();
        let (_, _, tombs2) =
            merge_two_dir_stores(dir_a.path(), &mut idx_a2, dir_b.path(), &mut idx_b2, false).unwrap();
        assert_eq!(tombs2, 1);
        assert!(idx_a2.records.is_empty());
        assert!(idx_b2.records.is_empty());
    }

    #[test]
    fn sync_git_store_fails_closed_on_unreachable_remote() {
        let tmp = TempDir::new().unwrap();
        let paths = BerthPaths {
            config_file: tmp.path().join("cfg/berth.json"),
            state_dir: tmp.path().join("state"),
        };
        let err = sync_git_store(
            &paths,
            "broken",
            "ssh://nonexistent.invalid/repo.git",
            "main",
            SyncDirection::PullOnly,
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("unreachable or unauthorized") || msg.contains("git fetch"),
            "expected remote failure, got: {msg}"
        );
    }

    #[test]
    fn rejects_embedded_git_credentials_and_sanitizes_diagnostics() {
        assert!(validate_git_remote_args("https://user:ghp_secret@github.com/org/repo.git", "main").is_err());
        assert!(validate_git_remote_args("https://token@github.com/org/repo.git", "main").is_err());
        assert!(validate_git_remote_args("ssh://alice:pass123@example.com/repo.git", "main").is_err());
        assert!(validate_git_remote_args("ssh://alice@example.com/repo.git", "main").is_ok());

        let raw = "fatal: could not read from https://alice:ghp_123456@github.com/org/repo.git: 403";
        let clean = sanitize_url_credentials(raw);
        assert!(!clean.contains("ghp_123456"));
        assert!(clean.contains("https://<redacted>@github.com/org/repo.git"));

        // Non-allowlisted schemes & punctuation inside passwords MUST also be redacted!
        let custom = "rejected 'ftp://bob:p)a'ss\"word@files.example.com/vault' and git+ssh://tok'en@host/r";
        let clean_custom = sanitize_url_credentials(custom);
        assert!(!clean_custom.contains("p)a'ss"));
        assert!(!clean_custom.contains("tok'en"));
        assert!(clean_custom.contains("ftp://<redacted>@files.example.com/vault"));
        assert!(clean_custom.contains("git+ssh://<redacted>@host/r"));

        // SCP-style user:pass@host:path MUST be redacted (even if remote path contains `://`,
        // extra `@`, password contains `@`, or bracketed IPv6 host `[::1]`) while normal git@host:path stays intact!
        let scp_raw = "error on 'alice:mysecret@github.com:org/repo.git', 'bob:pw123@host:http://x', 'carol:pw456@host:path/foo@bar', 'dave:p@ss789@host:dir/a@b:c', and 'eve:pw999@[::1]:repo/a@b' vs git@github.com:org/repo.git";
        let clean_scp = sanitize_url_credentials(scp_raw);
        assert!(!clean_scp.contains("mysecret"));
        assert!(!clean_scp.contains("pw123"));
        assert!(!clean_scp.contains("pw456"));
        assert!(!clean_scp.contains("p@ss789"));
        assert!(!clean_scp.contains("pw999"));
        assert!(clean_scp.contains("'<redacted>@github.com:org/repo.git'"));
        assert!(clean_scp.contains("'<redacted>@host:http://x'"));
        assert!(clean_scp.contains("'<redacted>@host:path/foo@bar'"));
        assert!(clean_scp.contains("'<redacted>@host:dir/a@b:c'"));
        assert!(clean_scp.contains("'<redacted>@[::1]:repo/a@b'"));
        assert!(clean_scp.contains("git@github.com:org/repo.git"));
    }

    #[test]
    fn r7_guarded_404_purge_and_uncached_200_tombstone_preserve_revision_order() {
        let dir = TempDir::new().unwrap();
        let built = build_bundle(
            BundleManifest {
                schema_version: 1,
                bundle_id: String::new(),
                logical_id: "claude-code:r7".into(),
                created_at: Utc::now(),
                producer_version: "2.3.0".into(),
                producer_os: "linux".into(),
                producer_arch: "x86_64".into(),
                provider: "claude-code".into(),
                source_session_id: "r7".into(),
                origin: "host".into(),
                title: "Revived".into(),
                description: String::new(),
                workspace_hint: "/work".into(),
                git_repo: String::new(),
                git_branch: String::new(),
                tags: vec![],
                message_count: 1,
                files: vec![],
                redaction: crate::redact::RedactionReport::new(),
            },
            vec![BundleInputFile {
                role: "transcript".into(),
                rel_path: "projects/work/r7.jsonl".into(),
                bytes: b"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n".to_vec(),
            }],
            None,
            &BundleEncryption::None,
            3,
        )
        .unwrap();

        let make_summary = |seq: i64| VaultRecordSummary {
            vault_id: "vlt_r7_item".into(),
            logical_id: "claude-code:r7".into(),
            revision: 1,
            provider: "claude-code".into(),
            source_session_id: "r7".into(),
            title: format!("rev-{seq}"),
            description: String::new(),
            workspace_hint: "/work".into(),
            git_repo: String::new(),
            git_branch: String::new(),
            tags: vec![],
            message_count: 1,
            raw_bytes: built.raw_bytes as i64,
            stored_bytes: built.stored_bytes as i64,
            sha256: built.sha256.clone(),
            encoding: built.encoding.clone(),
            encrypted: false,
            redacted: false,
            redacted_count: 0,
            pinned: false,
            change_seq: seq,
            updated_at: Utc::now(),
            deleted_at: None,
            tombstone_sha256: None,
            sealed_meta_b64: None,
        };

        // 1. Uncached 200 DELETE with authoritative sha256_hint at seq=10 MUST record a tombstone
        //    so a delayed earlier save (seq=8) cannot install the deleted row!
        local_dir_purge_matching_at_seq(dir.path(), "vlt_r7_item", Some(&built.sha256), 10).unwrap();
        local_dir_put_summary_and_bytes(dir.path(), &make_summary(8), &built.bytes).unwrap();
        let idx1 = local_dir_load_index(dir.path()).unwrap();
        assert!(!idx1.records.contains_key("vlt_r7_item"), "delayed seq=8 save must be blocked by seq=10 tombstone");

        // 2. Newer revival at seq=12 succeeds and installs blob + row.
        local_dir_put_summary_and_bytes(dir.path(), &make_summary(12), &built.bytes).unwrap();
        // 3. Delayed 404 purge observed at pre_local_seq=5 MUST NOT erase seq=12 revival!
        local_dir_purge_matching_if_seq_at_most(dir.path(), "vlt_r7_item", 5).unwrap();
        let idx2 = local_dir_load_index(dir.path()).unwrap();
        assert!(idx2.records.contains_key("vlt_r7_item"), "delayed 404 (max_seq=5) must not erase seq=12 revival");
        let (rec, _) = local_dir_get_bundle(dir.path(), "vlt_r7_item", &BundleDecryption::None).unwrap();
        assert_eq!(rec.change_seq, 12);

        // 4. Matching purge (max_seq=12) DOES remove it cleanly.
        local_dir_purge_matching_if_seq_at_most(dir.path(), "vlt_r7_item", 12).unwrap();
        let idx3 = local_dir_load_index(dir.path()).unwrap();
        assert!(!idx3.records.contains_key("vlt_r7_item"));
    }

    #[cfg(unix)]
    #[test]
    fn r7_cage_source_discovery_and_anchored_read_reject_symlinks_to_foreign_cage() {
        let tmp = TempDir::new().unwrap();
        let foreign_dir = tmp.path().join("acct-victim/home/.claude/projects/p");
        fs::create_dir_all(&foreign_dir).unwrap();
        let foreign_file = foreign_dir.join("secret.jsonl");
        fs::write(&foreign_file, "{\"sessionId\":\"victim-1\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"SECRET\"}}\n").unwrap();

        let attacker_home = tmp.path().join("acct-attacker/home");
        let attacker_claude = attacker_home.join(".claude");
        fs::create_dir_all(attacker_claude.join("projects")).unwrap();
        // Symlinked project directory pointing at victim cage!
        std::os::unix::fs::symlink(&foreign_dir, attacker_claude.join("projects/stolen")).unwrap();
        // Also symlinked leaf inside a real project dir!
        fs::create_dir_all(attacker_claude.join("projects/real")).unwrap();
        std::os::unix::fs::symlink(&foreign_file, attacker_claude.join("projects/real/link.jsonl")).unwrap();

        let listing = crate::providers::claude_code::ClaudeCode::list_sessions_in_home(&attacker_claude);
        assert!(listing.sessions.is_empty(), "cage discovery must skip symlinked project dirs and leaves");

        assert!(
            crate::sandbox::open_regular_file_under_anchor(
                &attacker_home,
                &attacker_claude.join("projects/stolen/secret.jsonl"),
            )
            .is_err(),
            "anchored read must refuse symlinked intermediate dir"
        );
        assert!(
            crate::sandbox::open_regular_file_under_anchor(
                &attacker_home,
                &attacker_claude.join("projects/real/link.jsonl"),
            )
            .is_err(),
            "anchored read must refuse symlinked leaf file"
        );
    }

    #[test]
    fn r7_sync_409_conflict_recovers_winning_blob_and_legacy_tombstone_never_unconditional() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let built = build_bundle(
            BundleManifest {
                schema_version: 1,
                bundle_id: String::new(),
                logical_id: "claude-code:r7-sync".into(),
                created_at: Utc::now(),
                producer_version: "2.3.0".into(),
                producer_os: "linux".into(),
                producer_arch: "x86_64".into(),
                provider: "claude-code".into(),
                source_session_id: "r7-sync".into(),
                origin: "host".into(),
                title: "Revived Winner".into(),
                description: String::new(),
                workspace_hint: "/work".into(),
                git_repo: String::new(),
                git_branch: String::new(),
                tags: vec![],
                message_count: 1,
                files: vec![],
                redaction: crate::redact::RedactionReport::new(),
            },
            vec![BundleInputFile {
                role: "transcript".into(),
                rel_path: "projects/work/r7-sync.jsonl".into(),
                bytes: b"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"REVIVED_CANARY\"}}\n".to_vec(),
            }],
            None,
            &BundleEncryption::None,
            3,
        )
        .unwrap();

        let revived_at = Utc::now();
        let winner = VaultRecordSummary {
            vault_id: "vlt_r7_sync_winner".into(),
            logical_id: "claude-code:r7-sync".into(),
            revision: 2,
            provider: "claude-code".into(),
            source_session_id: "r7-sync".into(),
            title: "Revived Winner".into(),
            description: String::new(),
            workspace_hint: "/work".into(),
            git_repo: String::new(),
            git_branch: String::new(),
            tags: vec![],
            message_count: 1,
            raw_bytes: built.raw_bytes as i64,
            stored_bytes: built.stored_bytes as i64,
            sha256: built.sha256.clone(),
            encoding: built.encoding.clone(),
            encrypted: false,
            redacted: false,
            redacted_count: 0,
            pinned: false,
            change_seq: 12,
            updated_at: revived_at,
            deleted_at: None,
            tombstone_sha256: None,
            sealed_meta_b64: None,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen_requests);
        let winner_srv = winner.clone();
        let bytes_srv = built.bytes.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..32 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("").to_string();
                seen_srv.lock().unwrap().push(first_line.clone());

                if first_line.starts_with("GET /api/v1/berth/vault/changes") {
                    let body = if first_line.contains("since=12") {
                        serde_json::json!({"code":0,"message":"ok","data":{"items":[],"next_seq":12}})
                    } else {
                        serde_json::json!({"code":0,"message":"ok","data":{"items":[winner_srv],"next_seq":12}})
                    }
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("DELETE /api/v1/berth/vault/sessions/") {
                    let body = r#"{"code":409,"message":"revived"}"#;
                    let resp = format!(
                        "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("GET /api/v1/berth/vault/sessions/")
                    && !first_line.contains("meta_only=1")
                {
                    let meta_b64 = base64::engine::general_purpose::STANDARD
                        .encode(serde_json::to_vec(&winner_srv).unwrap());
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Berth-Vault-Meta: {meta_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes_srv.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&bytes_srv);
                } else if first_line.starts_with("GET /api/v1/berth/vault/sessions/")
                    && first_line.contains("meta_only=1")
                {
                    let body = serde_json::json!({"code":0,"message":"ok","data":winner_srv}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let tmp = TempDir::new().unwrap();
        let paths = BerthPaths {
            config_file: tmp.path().join("cfg/berth.json"),
            state_dir: tmp.path().join("state"),
        };
        let central_url = format!("http://{addr}");
        let cfg = BerthConfig {
            schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
            central_url: central_url.clone(),
            api_key: "sk_test_r7_sync".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "auto".into(),
            isolation_mode: crate::berth::IsolationMode::Auto,
            allow_insecure_http_for_tests: true,
        };
        crate::berth::save_config(&paths, &cfg).unwrap();

        let owner_key = format!("key:{}", &sha256_hex(b"sk_test_r7_sync")[..16]);
        let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
        fs::create_dir_all(&owner_cache).unwrap();

        // Case 1: unpropagated tombstone with source_change_seq=5 hits 409 Conflict ->
        // MUST install winning server row + verified blob AND clear defeated tombstone!
        let mut idx = StoreIndexFile {
            schema_version: 1,
            updated_at: Utc::now(),
            last_change_seq: 5,
            records: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            pending_reconcile_vault_ids: BTreeSet::new(),
            pending_reconcile_min_seq: BTreeMap::new(),
            pending_reconcile_gen: BTreeMap::new(),
            reconcile_min_seq_per_id_v2: true,
        };
        idx.tombstones.insert(
            "vlt_r7_sync_winner".into(),
            TombstoneEntry {
                vault_id: "vlt_r7_sync_winner".into(),
                logical_id: "claude-code:r7-sync".into(),
                sha256: built.sha256.clone(),
                deleted_at: revived_at - chrono::Duration::seconds(60),
                propagated: false,
                change_seq: 0,
                source_change_seq: 5,
            },
        );
        local_dir_save_index(&owner_cache, &idx).unwrap();

        let report = sync_berth_cloud(&paths, "berth", SyncDirection::Both, false).unwrap();
        assert_eq!(report.pulled, 1);

        let after = local_dir_load_index(&owner_cache).unwrap();
        assert_eq!(after.last_change_seq, 12);
        assert!(after.records.contains_key("vlt_r7_sync_winner"), "winning revived row must be installed locally after 409");
        assert!(!after.tombstones.contains_key("vlt_r7_sync_winner"), "defeated local tombstone must be cleared");
        assert!(after.pending_reconcile_vault_ids.is_empty());
        let (restored, unpacked) =
            local_dir_get_bundle(&owner_cache, "vlt_r7_sync_winner", &BundleDecryption::None).unwrap();
        assert_eq!(restored.change_seq, 12);
        let raw_transcript = unpacked.files.values().next().unwrap();
        assert!(String::from_utf8_lossy(raw_transcript).contains("REVIVED_CANARY"));

        // Case 2: legacy R5 tombstone (`source_change_seq == 0`, even when `deleted_at > updated_at`
        // because the client deleted a stale cache AFTER the server revived while offline!)
        // MUST NEVER send DELETE and MUST preserve & install the live server winner!
        let mut idx2 = StoreIndexFile {
            schema_version: 1,
            updated_at: Utc::now(),
            last_change_seq: 5,
            records: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            pending_reconcile_vault_ids: BTreeSet::new(),
            pending_reconcile_min_seq: BTreeMap::new(),
            pending_reconcile_gen: BTreeMap::new(),
            reconcile_min_seq_per_id_v2: true,
        };
        idx2.tombstones.insert(
            built.sha256.clone(),
            TombstoneEntry {
                vault_id: "vlt_r7_sync_winner".into(),
                logical_id: "claude-code:r7-sync".into(),
                sha256: built.sha256.clone(),
                deleted_at: revived_at + chrono::Duration::seconds(120),
                propagated: false,
                change_seq: 0,
                source_change_seq: 0,
            },
        );
        local_dir_save_index(&owner_cache, &idx2).unwrap();
        let reqs_before_case2 = seen_requests.lock().unwrap().len();
        let _ = sync_berth_cloud(&paths, "berth", SyncDirection::Both, false).unwrap();

        let reqs = seen_requests.lock().unwrap().clone();
        for r in &reqs[reqs_before_case2..] {
            assert!(
                !r.starts_with("DELETE "),
                "legacy source_change_seq=0 tombstone MUST NEVER delete a live server winner, saw: {r}"
            );
        }
        let after2 = local_dir_load_index(&owner_cache).unwrap();
        assert!(after2.records.contains_key("vlt_r7_sync_winner"));

        // Case 3: Directional sync (`PullOnly` -> `PushOnly` -> `PullOnly`) MUST durably record
        // `pending_reconcile_vault_ids` and restore the seq=12 winner on the final `PullOnly`
        // even though `last_change_seq` already advanced to 12!
        let mut idx3 = StoreIndexFile {
            schema_version: 1,
            updated_at: Utc::now(),
            last_change_seq: 5,
            records: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            pending_reconcile_vault_ids: BTreeSet::new(),
            pending_reconcile_min_seq: BTreeMap::new(),
            pending_reconcile_gen: BTreeMap::new(),
            reconcile_min_seq_per_id_v2: true,
        };
        idx3.tombstones.insert(
            "vlt_r7_sync_winner".into(),
            TombstoneEntry {
                vault_id: "vlt_r7_sync_winner".into(),
                logical_id: "claude-code:r7-sync".into(),
                sha256: built.sha256.clone(),
                deleted_at: revived_at - chrono::Duration::seconds(60),
                propagated: false,
                change_seq: 0,
                source_change_seq: 5,
            },
        );
        local_dir_save_index(&owner_cache, &idx3).unwrap();
        let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
        let mid1 = local_dir_load_index(&owner_cache).unwrap();
        assert_eq!(mid1.last_change_seq, 12);
        assert!(mid1.pending_reconcile_vault_ids.contains("vlt_r7_sync_winner"));

        let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PushOnly, false).unwrap();
        let mid2 = local_dir_load_index(&owner_cache).unwrap();
        assert!(mid2.tombstones.get("vlt_r7_sync_winner").is_some_and(|t| t.propagated));
        assert!(mid2.pending_reconcile_vault_ids.contains("vlt_r7_sync_winner"));

        let rep3 = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
        assert_eq!(rep3.pulled, 1);
        let final3 = local_dir_load_index(&owner_cache).unwrap();
        assert!(final3.records.contains_key("vlt_r7_sync_winner"));
        assert!(final3.pending_reconcile_vault_ids.is_empty());
        assert!(local_dir_get_bundle(&owner_cache, "vlt_r7_sync_winner", &BundleDecryption::None).is_ok());

        drop(server);
    }

    #[test]
    fn r8_sibling_shared_digest_and_older_tombstone_and_scp_redaction_and_fifo() {
        // 1. Sibling `vlt_*` records sharing identical sha256 bytes: deleting one MUST preserve
        //    the sibling row and its `.bhv1` blob, AND an older server tombstone MUST NOT consume
        //    a newer unpropagated local delete intent!
        let dir = TempDir::new().unwrap();
        let built = build_bundle(
            BundleManifest {
                schema_version: 1,
                bundle_id: String::new(),
                logical_id: "claude-code:sib-a".into(),
                created_at: Utc::now(),
                producer_version: "2.3.0".into(),
                producer_os: "linux".into(),
                producer_arch: "x86_64".into(),
                provider: "claude-code".into(),
                source_session_id: "sib-a".into(),
                origin: "host".into(),
                title: "Sibling A".into(),
                description: String::new(),
                workspace_hint: "/work".into(),
                git_repo: String::new(),
                git_branch: String::new(),
                tags: vec![],
                message_count: 1,
                files: vec![],
                redaction: crate::redact::RedactionReport::new(),
            },
            vec![BundleInputFile {
                role: "transcript".into(),
                rel_path: "projects/work/sib.jsonl".into(),
                bytes: b"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"shared\"}}\n".to_vec(),
            }],
            None,
            &BundleEncryption::None,
            3,
        )
        .unwrap();

        let make_sib = |vid: &str, lid: &str, seq: i64| VaultRecordSummary {
            vault_id: vid.into(),
            logical_id: lid.into(),
            revision: 1,
            provider: "claude-code".into(),
            source_session_id: lid.into(),
            title: vid.into(),
            description: String::new(),
            workspace_hint: "/work".into(),
            git_repo: String::new(),
            git_branch: String::new(),
            tags: vec![],
            message_count: 1,
            raw_bytes: built.raw_bytes as i64,
            stored_bytes: built.stored_bytes as i64,
            sha256: built.sha256.clone(),
            encoding: built.encoding.clone(),
            encrypted: false,
            redacted: true,
            redacted_count: 0,
            pinned: false,
            updated_at: Utc::now(),
            deleted_at: None,
            tombstone_sha256: None,
            change_seq: seq,
            sealed_meta_b64: None,
        };

        local_dir_put_summary_and_bytes(dir.path(), &make_sib("vlt_sib_a", "claude-code:sib-a", 10), &built.bytes).unwrap();
        local_dir_put_summary_and_bytes(dir.path(), &make_sib("vlt_sib_b", "claude-code:sib-b", 11), &built.bytes).unwrap();
        let idx_both = local_dir_load_index(dir.path()).unwrap();
        assert!(idx_both.records.contains_key("vlt_sib_a"));
        assert!(idx_both.records.contains_key("vlt_sib_b"));

        // Offline delete of sibling A (source_change_seq=10) MUST preserve sibling B and its blob!
        assert!(local_dir_delete_if_present(dir.path(), "vlt_sib_a").unwrap());
        let idx_after_del = local_dir_load_index(dir.path()).unwrap();
        assert!(!idx_after_del.records.contains_key("vlt_sib_a"));
        assert!(idx_after_del.records.contains_key("vlt_sib_b"));
        let blob_path = dir.path().join("objects").join(&built.sha256[..2]).join(format!("{}.bhv1", built.sha256));
        assert!(blob_path.is_file(), "shared blob must stay on disk while sibling vlt_sib_b is live");

        // An older server tombstone at seq=5 MUST NOT consume the newer local unpropagated delete
        // intent for vlt_sib_a (source_change_seq=10)!
        local_dir_purge_matching_at_seq(dir.path(), "vlt_sib_a", Some(&built.sha256), 5).unwrap();
        let idx_after_old_purge = local_dir_load_index(dir.path()).unwrap();
        let ts_a = idx_after_old_purge.tombstones.get("vlt_sib_a").expect("local delete intent for vlt_sib_a must remain");
        assert!(!ts_a.propagated, "older server tombstone seq=5 must NOT mark newer source_change_seq=10 intent propagated");
        assert_eq!(ts_a.source_change_seq, 10);
        assert!(idx_after_old_purge.records.contains_key("vlt_sib_b"));
        assert!(blob_path.is_file());

        // 2. Ambiguous SCP credentials (password containing `@` followed by `:` before real host)
        //    MUST NEVER leak any password suffix in either sanitizer or validation diagnostics!
        let ambig = "rejected 'frank:p@ss:word@host:org/repo' and 'grace:p@ss:word@10.0.0.1/repo'";
        let clean_ambig = sanitize_url_credentials(ambig);
        assert!(!clean_ambig.contains("p@ss"));
        assert!(!clean_ambig.contains("ss:word"));
        assert!(!clean_ambig.contains("word@"));
        assert!(clean_ambig.contains("'<redacted-remote>'"));

        let err_msg = validate_git_remote_args("frank:p@ss:word@host:org/repo", "main")
            .unwrap_err()
            .to_string();
        assert!(!err_msg.contains("ss:word"));
        assert!(!err_msg.contains("p@ss"));

        // 2b. Rejected HTTPS remote with ASCII whitespace inside password MUST omit credentials
        //     from CLI validation errors AND redact the whole value in registry display/JSON!
        let ws_https = "https://alice:my secret@github.com/org/repo.git";
        let ws_err = validate_git_remote_args(ws_https, "main").unwrap_err().to_string();
        assert!(!ws_err.contains("my secret"), "whitespace password must never appear in validation error: {ws_err}");
        let mut reg = StoreRegistryConfig::default();
        reg.stores.insert(
            "badgit".into(),
            NamedStore {
                name: "badgit".into(),
                backend: StoreBackendConfig::Git {
                    url: ws_https.into(),
                    branch: "main".into(),
                },
                encrypt_by_default: false,
            },
        );
        let sanitized_json = serde_json::to_string(&sanitize_store_registry(&reg)).unwrap();
        assert!(!sanitized_json.contains("my secret"), "sanitized store registry JSON must redact whitespace password: {sanitized_json}");
        assert!(sanitized_json.contains("https://<redacted>@github.com/org/repo.git"));

        // 2b-i. HTTPS remote carrying a query token MUST fail validation without echoing the token
        //       AND be redacted in BOTH JSON registry output and text listings!
        let query_tok = "https://git.example.com/org/repo.git?private_token=supersecret99";
        let q_err = validate_git_remote_args(query_tok, "main").unwrap_err().to_string();
        assert!(!q_err.contains("supersecret99"), "query token must never appear in validation error: {q_err}");
        let q_backend = StoreBackendConfig::Git {
            url: query_tok.into(),
            branch: "main".into(),
        };
        let mut q_reg = StoreRegistryConfig::default();
        q_reg.stores.insert(
            "qtok".into(),
            NamedStore {
                name: "qtok".into(),
                backend: q_backend.clone(),
                encrypt_by_default: false,
            },
        );
        let q_json = serde_json::to_string(&sanitize_store_registry(&q_reg)).unwrap();
        let q_text = crate::session_hub::format_store_backend(&q_backend);
        assert!(!q_json.contains("supersecret99"), "JSON listing must redact query token: {q_json}");
        assert!(!q_text.contains("supersecret99"), "text listing must redact query token: {q_text}");
        assert!(q_json.contains("?<redacted>"));
        assert!(q_text.contains("?<redacted>"));

        // Fragment BEFORE `?` (`#secret_frag_99?foo=bar`) MUST redact starting at `#`, NEVER leaving
        // the fragment text visible before `?`!
        let frag_tok = "https://git.example.com/org/repo.git#secret_frag_99?foo=bar";
        let frag_backend = StoreBackendConfig::Git {
            url: frag_tok.into(),
            branch: "main".into(),
        };
        let mut f_reg = StoreRegistryConfig::default();
        f_reg.stores.insert(
            "ftok".into(),
            NamedStore {
                name: "ftok".into(),
                backend: frag_backend.clone(),
                encrypt_by_default: false,
            },
        );
        let f_json = serde_json::to_string(&sanitize_store_registry(&f_reg)).unwrap();
        let f_text = crate::session_hub::format_store_backend(&frag_backend);
        assert!(!f_json.contains("secret_frag_99"), "JSON listing leaked fragment secret before ?: {f_json}");
        assert!(!f_text.contains("secret_frag_99"), "text listing leaked fragment secret before ?: {f_text}");
        assert!(f_json.contains("#<redacted>"));
        assert!(f_text.contains("#<redacted>"));

        // 2b-ii. Ambiguous saved remote (credential-bearing SCP prefix whose path contains an
        //        inner URI with userinfo) MUST NEVER leak EITHER outer or inner secret in
        //        EITHER JSON store registry output OR human-readable store listing!
        let nested_ambig = "alice:supersecret@git.example.com:org/https://bob:inner@other/repo.git";
        let nested_backend = StoreBackendConfig::Git {
            url: nested_ambig.into(),
            branch: "main".into(),
        };
        let mut reg_nested = StoreRegistryConfig::default();
        reg_nested.stores.insert(
            "nested".into(),
            NamedStore {
                name: "nested".into(),
                backend: nested_backend.clone(),
                encrypt_by_default: false,
            },
        );
        let nested_json = serde_json::to_string(&sanitize_store_registry(&reg_nested)).unwrap();
        let nested_text = crate::session_hub::format_store_backend(&nested_backend);
        for (label, out) in [("JSON", &nested_json), ("text", &nested_text)] {
            assert!(!out.contains("supersecret"), "{label} listing leaked outer secret: {out}");
            assert!(!out.contains("inner"), "{label} listing leaked inner secret: {out}");
            assert!(!out.contains("alice:"), "{label} listing leaked outer userinfo: {out}");
            assert!(out.contains("<redacted-remote>"), "{label} listing must collapse ambiguous remote: {out}");
        }

        // 2c. Exact R10 6-step race:
        //     - Pull 1 stages rev=10 while a local delete targets source_change_seq=5.
        //     - Pull 2 observes rev=11, defers it (min_seq=11, gen=1), and advances last_change_seq=11.
        //     - PushOnly receives 409 Conflict and settles the losing delete at source_change_seq=5
        //       (propagated=true, change_seq=5), bumping gen=2 and keeping min_seq=11!
        //     - Now Pull 1 acquires StoreDirLock with staged rev=10 (`10 > 5` on tombstone, yet
        //       `10 < min_seq=11`!): MUST refuse to install rev=10 AND MUST preserve
        //       `pending_reconcile_vault_ids` + `pending_reconcile_min_seq=11` so the next pull
        //       downloads and installs the true rev=11 winner!
        {
            use std::io::{Read as _, Write as _};
            use std::net::TcpListener;
            use std::sync::{Arc, Mutex};

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stale_item = make_sib("vlt_r9_race", "claude-code:r9-race", 10);
            let winner_item = make_sib("vlt_r9_race", "claude-code:r9-race", 11);
            let bytes_srv = built.bytes.clone();
            let tmp_race = TempDir::new().unwrap();
            let paths = BerthPaths {
                config_file: tmp_race.path().join("cfg/berth.json"),
                state_dir: tmp_race.path().join("state"),
            };
            let central_url = format!("http://{addr}");
            let cfg = BerthConfig {
                schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
                central_url: central_url.clone(),
                api_key: "sk_test_r9_race".into(),
                platform_keys: BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "auto".into(),
                isolation_mode: crate::berth::IsolationMode::Auto,
                allow_insecure_http_for_tests: true,
            };
            crate::berth::save_config(&paths, &cfg).unwrap();
            let owner_key = format!("key:{}", &sha256_hex(b"sk_test_r9_race")[..16]);
            let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
            fs::create_dir_all(&owner_cache).unwrap();

            let mut init_idx = StoreIndexFile {
                schema_version: 1,
                updated_at: Utc::now(),
                last_change_seq: 10,
                records: BTreeMap::new(),
                tombstones: BTreeMap::new(),
                pending_reconcile_vault_ids: BTreeSet::from(["vlt_r9_race".to_string()]),
                pending_reconcile_min_seq: BTreeMap::new(),
                pending_reconcile_gen: BTreeMap::new(),
                reconcile_min_seq_per_id_v2: true,
            };
            init_idx.tombstones.insert(
                "vlt_r9_race".into(),
                TombstoneEntry {
                    vault_id: "vlt_r9_race".into(),
                    logical_id: "claude-code:r9-race".into(),
                    sha256: built.sha256.clone(),
                    deleted_at: Utc::now() - chrono::Duration::seconds(30),
                    propagated: true,
                    change_seq: 5,
                    source_change_seq: 5,
                },
            );
            local_dir_save_index(&owner_cache, &init_idx).unwrap();

            let cache_for_srv = owner_cache.clone();
            let sha_for_srv = built.sha256.clone();
            let phase = Arc::new(Mutex::new(0usize));
            let phase_srv = Arc::clone(&phase);
            let srv = std::thread::spawn(move || {
                for _ in 0..12 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    let cur_phase = *phase_srv.lock().unwrap();
                    if first.starts_with("GET /api/v1/berth/vault/changes") {
                        let body = r#"{"code":0,"message":"ok","data":{"items":[],"next_seq":11}}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.contains("meta_only=1") {
                        let item = if cur_phase == 0 { &stale_item } else { &winner_item };
                        let body = serde_json::json!({"code":0,"message":"ok","data":item}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.starts_with("GET /api/v1/berth/vault/sessions/") {
                        let item = if cur_phase == 0 {
                            // Inject Pull 2 deferring rev=11 (last_change_seq=11, min_seq=11) +
                            // PushOnly 409 settling the losing delete at source_change_seq=5!
                            let mut cur = local_dir_load_index(&cache_for_srv).unwrap();
                            cur.last_change_seq = 11;
                            cur.tombstones.insert(
                                "vlt_r9_race".into(),
                                TombstoneEntry {
                                    vault_id: "vlt_r9_race".into(),
                                    logical_id: "claude-code:r9-race".into(),
                                    sha256: sha_for_srv.clone(),
                                    deleted_at: Utc::now(),
                                    propagated: true,
                                    change_seq: 5,
                                    source_change_seq: 5,
                                },
                            );
                            cur.pending_reconcile_vault_ids.insert("vlt_r9_race".into());
                            cur.pending_reconcile_min_seq.insert("vlt_r9_race".into(), 11);
                            cur.pending_reconcile_gen.insert("vlt_r9_race".into(), 2);
                            local_dir_save_index(&cache_for_srv, &cur).unwrap();
                            *phase_srv.lock().unwrap() = 1;
                            &stale_item
                        } else {
                            &winner_item
                        };
                        let meta_b64 = base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(item).unwrap());
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Berth-Vault-Meta: {meta_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes_srv.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&bytes_srv);
                    }
                }
            });

            // Stale Pull 1 (rev=10) MUST NOT install rev=10 and MUST NOT clear pending_reconcile!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let after_stale = local_dir_load_index(&owner_cache).unwrap();
            assert!(!after_stale.records.contains_key("vlt_r9_race"), "stale rev=10 pull must NOT install when pending_reconcile_min_seq is 11 (even though losing tombstone settled at 5)");
            assert!(
                after_stale.pending_reconcile_vault_ids.contains("vlt_r9_race"),
                "stale pull MUST NOT clear pending_reconcile_vault_ids"
            );
            assert_eq!(after_stale.pending_reconcile_min_seq.get("vlt_r9_race").copied(), Some(11));

            // Subsequent Pull fetches rev=11 -> installs rev=11 cleanly and clears pending_reconcile!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let after_winner = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(after_winner.records.get("vlt_r9_race").map(|r| r.change_seq), Some(11));
            assert!(!after_winner.pending_reconcile_vault_ids.contains("vlt_r9_race"));
            drop(srv);
        }

        // 2d. R11 P1 #5: PushOnly 409 when unrelated records advanced feed cursor (`last_change_seq=50`)
        //     past this record's real server winner (`rev=11`, local losing delete `source_change_seq=5`):
        //     PushOnly 409 MUST NOT use feed-wide `last_change_seq=50` as per-ID floor, so the real
        //     server winner `rev=11` cleanly installs and clears `pending_reconcile_vault_ids`!
        {
            use std::io::{Read as _, Write as _};
            use std::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let tmp_home = TempDir::new().unwrap();
            let paths = BerthPaths {
                config_file: tmp_home.path().join("cfg/berth.json"),
                state_dir: tmp_home.path().join("state"),
            };
            let central_url = format!("http://{addr}");
            let cfg = BerthConfig {
                schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
                central_url: central_url.clone(),
                api_key: "sk-test-r11-vault-cursor-50".into(),
                platform_keys: BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "auto".into(),
                isolation_mode: crate::berth::IsolationMode::Auto,
                allow_insecure_http_for_tests: true,
            };
            crate::berth::save_config(&paths, &cfg).unwrap();
            let owner_key = format!("key:{}", &sha256_hex(b"sk-test-r11-vault-cursor-50")[..16]);
            let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
            fs::create_dir_all(&owner_cache).unwrap();
            let winner_item = make_sib("vlt_cursor_50", "claude-code:cursor-50", 11);
            let bytes_srv = built.bytes.clone();
            let mut init_idx = local_dir_load_index(&owner_cache).unwrap();
            // Unrelated records already pushed the feed cursor to 50!
            init_idx.last_change_seq = 50;
            // Local unpropagated delete targeting cached rev=5!
            init_idx.tombstones.insert(
                "vlt_cursor_50".into(),
                TombstoneEntry {
                    vault_id: "vlt_cursor_50".into(),
                    logical_id: "claude-code:cursor-50".into(),
                    sha256: built.sha256.clone(),
                    deleted_at: Utc::now(),
                    propagated: false,
                    change_seq: 0,
                    source_change_seq: 5,
                },
            );
            local_dir_save_index(&owner_cache, &init_idx).unwrap();

            let srv = std::thread::spawn(move || {
                for _ in 0..8 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    if first.starts_with("DELETE /api/v1/berth/vault/sessions/vlt_cursor_50") {
                        let body = r#"{"code":409,"message":"conflict"}"#;
                        let resp = format!("HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.starts_with("GET /api/v1/berth/vault/changes") {
                        let body = r#"{"code":0,"message":"ok","data":{"items":[],"next_seq":50}}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.contains("meta_only=1") {
                        let body = serde_json::json!({"code":0,"message":"ok","data":&winner_item}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.starts_with("GET /api/v1/berth/vault/sessions/vlt_cursor_50") {
                        let meta_b64 = base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&winner_item).unwrap());
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Berth-Vault-Meta: {meta_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes_srv.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&bytes_srv);
                    }
                }
            });

            // 1) PushOnly gets HTTP 409: floor MUST be 6 (`source_change_seq + 1`), NOT 50!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PushOnly, false).unwrap();
            let after_push = local_dir_load_index(&owner_cache).unwrap();
            assert!(after_push.pending_reconcile_vault_ids.contains("vlt_cursor_50"));
            assert_eq!(
                after_push.pending_reconcile_min_seq.get("vlt_cursor_50").copied(),
                Some(6),
                "PushOnly 409 must NOT clamp per-ID floor to unrelated feed-wide last_change_seq=50"
            );

            // 2) PullOnly reconciles real winner rev=11 cleanly even though cursor is 50!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let after_pull = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(
                after_pull.records.get("vlt_cursor_50").map(|r| r.change_seq),
                Some(11),
                "real winner rev=11 must converge even when feed cursor is 50"
            );
            assert!(!after_pull.pending_reconcile_vault_ids.contains("vlt_cursor_50"));
            drop(srv);
        }

        // 2e. Exact R10-written index upgrade regression: an existing on-disk `index.json` written
        //     by R10 (WITHOUT `reconcile_min_seq_per_id_v2`) containing feed-inflated floor `50`
        //     for a settled tombstone (`source_change_seq = 5`) MUST heal automatically on load
        //     and install server winner `rev = 11` on `PullOnly`!
        {
            use base64::Engine as _;
            use std::io::{Read, Write};
            use std::net::TcpListener;

            let tmp_up = TempDir::new().unwrap();
            let paths = BerthPaths {
                config_file: tmp_up.path().join("cfg/berth.json"),
                state_dir: tmp_up.path().join("state"),
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let central_url = format!("http://{addr}");
            let cfg = BerthConfig {
                schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
                central_url: central_url.clone(),
                api_key: "sk_test_r10_upgrade".into(),
                platform_keys: BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "auto".into(),
                isolation_mode: crate::berth::IsolationMode::Auto,
                allow_insecure_http_for_tests: true,
            };
            crate::berth::save_config(&paths, &cfg).unwrap();
            let owner_key = format!("key:{}", &sha256_hex(b"sk_test_r10_upgrade")[..16]);
            let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
            fs::create_dir_all(&owner_cache).unwrap();

            // Write raw R10-format index.json directly to disk (no `reconcile_min_seq_per_id_v2` field!).
            let del_at = (Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
            let raw_r10_json = serde_json::json!({
                "schema_version": 1,
                "updated_at": Utc::now().to_rfc3339(),
                "last_change_seq": 50,
                "records": {},
                "tombstones": {
                    "vlt_r10_upgrade": {
                        "vault_id": "vlt_r10_upgrade",
                        "logical_id": "claude-code:r10-upgrade-winner",
                        "sha256": built.sha256,
                        "deleted_at": del_at,
                        "propagated": true,
                        "change_seq": 5,
                        "source_change_seq": 5
                    }
                },
                "pending_reconcile_vault_ids": ["vlt_r10_upgrade"],
                "pending_reconcile_min_seq": { "vlt_r10_upgrade": 50 },
                "pending_reconcile_gen": { "vlt_r10_upgrade": 1 }
            });
            fs::write(
                owner_cache.join(LOCAL_INDEX_FILE),
                serde_json::to_vec_pretty(&raw_r10_json).unwrap(),
            )
            .unwrap();

            let healed = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(
                healed.pending_reconcile_min_seq.get("vlt_r10_upgrade").copied(),
                Some(6),
                "legacy R10 floor=50 must heal on load to per-ID floor source_change_seq+1=6"
            );
            assert_eq!(healed.pending_reconcile_gen.get("vlt_r10_upgrade").copied(), Some(2));
            assert!(healed.reconcile_min_seq_per_id_v2);

            let winner_item = make_sib("vlt_r10_upgrade", "claude-code:r10-upgrade-winner", 11);
            let bytes_srv = built.bytes.clone();
            let srv = std::thread::spawn(move || {
                for _ in 0..8 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    if first.starts_with("GET /api/v1/berth/vault/changes") {
                        let body = r#"{"code":0,"message":"ok","data":{"items":[],"next_seq":50}}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.contains("meta_only=1") {
                        let body = serde_json::json!({"code":0,"message":"ok","data":&winner_item}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.starts_with("GET /api/v1/berth/vault/sessions/vlt_r10_upgrade") {
                        let meta_b64 = base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&winner_item).unwrap());
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Berth-Vault-Meta: {meta_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes_srv.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&bytes_srv);
                    }
                }
            });

            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let after_upgrade_pull = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(
                after_upgrade_pull.records.get("vlt_r10_upgrade").map(|r| r.change_seq),
                Some(11),
                "R10 upgraded index MUST converge and install server winner rev=11"
            );
            assert!(!after_upgrade_pull.pending_reconcile_vault_ids.contains("vlt_r10_upgrade"));
            assert!(!after_upgrade_pull.tombstones.contains_key("vlt_r10_upgrade"));
            drop(srv);
        }

        // 2f. R13 P2 regression: Overlapping unmarked R11->R12 upgrade MUST NOT let a stale
        //     pre-upgrade pull (`snap_gen = 1`, staged `rev = 10`) insert `rev = 10` even after
        //     migration lowers an unmarked floor and bumps `pending_reconcile_gen`!
        {
            use base64::Engine as _;
            use std::io::{Read, Write};
            use std::net::TcpListener;
            use std::sync::{Arc, Mutex};

            let tmp_ov = TempDir::new().unwrap();
            let paths = BerthPaths {
                config_file: tmp_ov.path().join("cfg/berth.json"),
                state_dir: tmp_ov.path().join("state"),
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let central_url = format!("http://{addr}");
            let cfg = BerthConfig {
                schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
                central_url: central_url.clone(),
                api_key: "sk_test_r13_overlap_upgrade".into(),
                platform_keys: BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "auto".into(),
                isolation_mode: crate::berth::IsolationMode::Auto,
                allow_insecure_http_for_tests: true,
            };
            crate::berth::save_config(&paths, &cfg).unwrap();
            let owner_key = format!("key:{}", &sha256_hex(b"sk_test_r13_overlap_upgrade")[..16]);
            let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
            fs::create_dir_all(&owner_cache).unwrap();

            // Start with clean v2 index (`gen = 1`, `min_seq = 6`), then DURING Pull 1's GET
            // (which returns stale rev=10), replace on-disk index with an unmarked R11 index
            // (`min_seq = 11`, `gen = 1`, `reconcile_min_seq_per_id_v2` omitted) simulating an
            // overlapping R11->R12 upgrade -> loader bumps `fresh_gen = 2 != snap_gen (1)` and
            // MUST refuse to insert stale rev=10!
            let del_at = Utc::now() - chrono::Duration::seconds(30);
            let mut init_idx = local_dir_load_index(&owner_cache).unwrap();
            init_idx.last_change_seq = 50;
            init_idx.tombstones.insert(
                "vlt_r13_ov".into(),
                TombstoneEntry {
                    vault_id: "vlt_r13_ov".into(),
                    logical_id: "claude-code:r13-ov".into(),
                    sha256: built.sha256.clone(),
                    deleted_at: del_at,
                    propagated: true,
                    change_seq: 5,
                    source_change_seq: 5,
                },
            );
            init_idx.pending_reconcile_vault_ids.insert("vlt_r13_ov".into());
            init_idx.pending_reconcile_min_seq.insert("vlt_r13_ov".into(), 6);
            init_idx.pending_reconcile_gen.insert("vlt_r13_ov".into(), 1);
            local_dir_save_index(&owner_cache, &init_idx).unwrap();

            let stale_item = make_sib("vlt_r13_ov", "claude-code:r13-ov", 10);
            let winner_item = make_sib("vlt_r13_ov", "claude-code:r13-ov", 11);
            let bytes_srv = built.bytes.clone();
            let cache_for_srv = owner_cache.clone();
            let sha_for_srv = built.sha256.clone();
            let phase = Arc::new(Mutex::new(0usize));
            let phase_srv = Arc::clone(&phase);
            let srv = std::thread::spawn(move || {
                for _ in 0..10 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    let cur_phase = *phase_srv.lock().unwrap();
                    if first.starts_with("GET /api/v1/berth/vault/changes") {
                        let body = r#"{"code":0,"message":"ok","data":{"items":[],"next_seq":50}}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.contains("meta_only=1") {
                        let item = if cur_phase == 0 { &stale_item } else { &winner_item };
                        let body = serde_json::json!({"code":0,"message":"ok","data":item}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.starts_with("GET /api/v1/berth/vault/sessions/vlt_r13_ov") {
                        let item = if cur_phase == 0 {
                            // Inject raw unmarked R11 index (`min_seq=11`, `gen=1`) while Pull 1 holds `snap_gen=1`!
                            let raw_r11 = serde_json::json!({
                                "schema_version": 1,
                                "updated_at": Utc::now().to_rfc3339(),
                                "last_change_seq": 50,
                                "records": {},
                                "tombstones": {
                                    "vlt_r13_ov": {
                                        "vault_id": "vlt_r13_ov",
                                        "logical_id": "claude-code:r13-ov",
                                        "sha256": sha_for_srv,
                                        "deleted_at": del_at.to_rfc3339(),
                                        "propagated": true,
                                        "change_seq": 5,
                                        "source_change_seq": 5
                                    }
                                },
                                "pending_reconcile_vault_ids": ["vlt_r13_ov"],
                                "pending_reconcile_min_seq": { "vlt_r13_ov": 11 },
                                "pending_reconcile_gen": { "vlt_r13_ov": 1 }
                            });
                            fs::write(
                                cache_for_srv.join(LOCAL_INDEX_FILE),
                                serde_json::to_vec_pretty(&raw_r11).unwrap(),
                            )
                            .unwrap();
                            *phase_srv.lock().unwrap() = 1;
                            &stale_item
                        } else {
                            &winner_item
                        };
                        let meta_b64 = base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(item).unwrap());
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Berth-Vault-Meta: {meta_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes_srv.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&bytes_srv);
                    }
                }
            });

            // Stale Pull 1 MUST NOT insert rev=10 during overlapping R11->R12 upgrade!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let mid = local_dir_load_index(&owner_cache).unwrap();
            assert!(
                !mid.records.contains_key("vlt_r13_ov"),
                "stale rev=10 pull MUST NOT insert during overlapping R11->R12 upgrade"
            );
            assert!(mid.pending_reconcile_vault_ids.contains("vlt_r13_ov"));

            // Next Pull 2 starts with fresh generation and installs authoritative rev=11!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let done_idx = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(done_idx.records.get("vlt_r13_ov").map(|r| r.change_seq), Some(11));
            assert!(!done_idx.pending_reconcile_vault_ids.contains("vlt_r13_ov"));
            drop(srv);
        }

        // 2g. R14 P2 regression: Stale remote tombstone (earlier generation OR below
        //     `pending_reconcile_min_seq`) MUST NOT remove a live record, unlink its blob,
        //     or clear `pending_reconcile_vault_ids`!
        {
            use std::io::{Read, Write};
            use std::net::TcpListener;
            use std::sync::{Arc, Mutex};

            let tmp_ts = TempDir::new().unwrap();
            let paths = BerthPaths {
                config_file: tmp_ts.path().join("cfg/berth.json"),
                state_dir: tmp_ts.path().join("state"),
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let central_url = format!("http://{addr}");
            let cfg = BerthConfig {
                schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
                central_url: central_url.clone(),
                api_key: "sk_test_r14_stale_ts".into(),
                platform_keys: BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "auto".into(),
                isolation_mode: crate::berth::IsolationMode::Auto,
                allow_insecure_http_for_tests: true,
            };
            crate::berth::save_config(&paths, &cfg).unwrap();
            let owner_key = format!("key:{}", &sha256_hex(b"sk_test_r14_stale_ts")[..16]);
            let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
            fs::create_dir_all(&owner_cache).unwrap();
            store_verified_object_bytes(&owner_cache, &built.sha256, &built.bytes).unwrap();

            let mut idx = StoreIndexFile::default();
            idx.schema_version = 1;
            idx.updated_at = Utc::now();
            idx.reconcile_min_seq_per_id_v2 = true;
            idx.last_change_seq = 5;
            idx.pending_reconcile_vault_ids.insert("vlt_r14_ts".into());
            idx.pending_reconcile_min_seq.insert("vlt_r14_ts".into(), 10);
            idx.pending_reconcile_gen.insert("vlt_r14_ts".into(), 1);
            idx.records
                .insert("vlt_r14_ts".into(), make_sib("vlt_r14_ts", "claude-code:r14-ts", 9));
            local_dir_save_index(&owner_cache, &idx).unwrap();

            let stale_del_meta = serde_json::json!({
                "vault_id": "vlt_r14_ts",
                "logical_id": "claude-code:r14-ts",
                "provider": "claude-code",
                "source_session_id": "r14-ts",
                "title": "deleted-stale",
                "description": "",
                "tags": [],
                "workspace_hint": "/tmp/ws",
                "git_repo": "",
                "git_branch": "",
                "message_count": 2,
                "raw_bytes": built.bytes.len(),
                "stored_bytes": built.bytes.len(),
                "sha256": built.sha256,
                "tombstone_sha256": built.sha256,
                "encoding": "zstd",
                "encrypted": false,
                "redacted": true,
                "redacted_count": 0,
                "pinned": false,
                "revision": 1,
                "change_seq": 8,
                "updated_at": Utc::now().to_rfc3339(),
                "deleted_at": Utc::now().to_rfc3339()
            });
            let cache_hook = owner_cache.clone();
            let mutated = Arc::new(Mutex::new(false));
            let mutated_srv = Arc::clone(&mutated);
            let srv = std::thread::spawn(move || {
                for _ in 0..4 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    if first.starts_with("GET /api/v1/berth/vault/changes") {
                        let body = r#"{"code":0,"message":"ok","data":{"items":[],"next_seq":5}}"#;
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.contains("meta_only=1") {
                        // Simulate concurrent gen bump & floor lowering during by-ID lookup!
                        let mut m = mutated_srv.lock().unwrap();
                        if !*m {
                            *m = true;
                            let mut cur = local_dir_load_index(&cache_hook).unwrap();
                            cur.pending_reconcile_gen.insert("vlt_r14_ts".into(), 2);
                            cur.pending_reconcile_min_seq.insert("vlt_r14_ts".into(), 9);
                            local_dir_save_index(&cache_hook, &cur).unwrap();
                        }
                        let body = serde_json::json!({"code":0,"message":"ok","data":&stale_del_meta}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
            });
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let after_ts = local_dir_load_index(&owner_cache).unwrap();
            assert!(
                after_ts.records.contains_key("vlt_r14_ts"),
                "stale tombstone must NOT delete live record before gen/floor check"
            );
            assert!(
                owner_cache
                    .join("objects")
                    .join(&built.sha256[..2])
                    .join(format!("{}.bhv1", built.sha256))
                    .is_file(),
                "stale tombstone must NOT unlink live record blob"
            );
            assert!(
                after_ts.pending_reconcile_vault_ids.contains("vlt_r14_ts"),
                "stale tombstone must NOT clear pending_reconcile_vault_ids"
            );
            drop(srv);
        }

        // 2h. R14 P2 regression: Older-generation pull fetching rev=12 from feed while a
        //     concurrent reconciler installs rev=11 & clears queue MUST re-queue `vlt_r14_rev12`
        //     before advancing `last_change_seq=12` so the next pull converges to rev=12!
        {
            use base64::Engine as _;
            use std::io::{Read, Write};
            use std::net::TcpListener;
            use std::sync::{Arc, Mutex};

            let tmp_c = TempDir::new().unwrap();
            let paths = BerthPaths {
                config_file: tmp_c.path().join("cfg/berth.json"),
                state_dir: tmp_c.path().join("state"),
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let central_url = format!("http://{addr}");
            let cfg = BerthConfig {
                schema: crate::berth::BERTH_CONFIG_SCHEMA.into(),
                central_url: central_url.clone(),
                api_key: "sk_test_r14_rev12_cursor".into(),
                platform_keys: BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "auto".into(),
                isolation_mode: crate::berth::IsolationMode::Auto,
                allow_insecure_http_for_tests: true,
            };
            crate::berth::save_config(&paths, &cfg).unwrap();
            let owner_key = format!("key:{}", &sha256_hex(b"sk_test_r14_rev12_cursor")[..16]);
            let owner_cache = berth_cache_root_for_owner(&paths, &central_url, &owner_key);
            fs::create_dir_all(&owner_cache).unwrap();

            let mut idx0 = StoreIndexFile::default();
            idx0.schema_version = 1;
            idx0.updated_at = Utc::now();
            idx0.reconcile_min_seq_per_id_v2 = true;
            idx0.last_change_seq = 10;
            local_dir_save_index(&owner_cache, &idx0).unwrap();

            let rev11_item = make_sib("vlt_r14_rev12", "claude-code:r14-rev12", 11);
            let rev12_item = make_sib("vlt_r14_rev12", "claude-code:r14-rev12", 12);
            let bytes_srv = built.bytes.clone();
            let sha_srv = built.sha256.clone();
            let cache_hook = owner_cache.clone();
            let injected = Arc::new(Mutex::new(false));
            let injected_srv = Arc::clone(&injected);
            let srv = std::thread::spawn(move || {
                for _ in 0..8 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                    if first.starts_with("GET /api/v1/berth/vault/changes") {
                        let body = if first.contains("since=10") {
                            serde_json::json!({"code":0,"message":"ok","data":{"items":[&rev12_item],"next_seq":12}}).to_string()
                        } else {
                            r#"{"code":0,"message":"ok","data":{"items":[],"next_seq":12}}"#.to_string()
                        };
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.contains("meta_only=1") {
                        let body = serde_json::json!({"code":0,"message":"ok","data":&rev12_item}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first.starts_with("GET /api/v1/berth/vault/sessions/vlt_r14_rev12") {
                        // On Pull 1's blob GET, simulate concurrent reconciler installing rev=11,
                        // bumping gen=1, and clearing pending_reconcile_vault_ids!
                        let mut done = injected_srv.lock().unwrap();
                        if !*done {
                            *done = true;
                            store_verified_object_bytes(&cache_hook, &sha_srv, &bytes_srv).unwrap();
                            let mut cur = local_dir_load_index(&cache_hook).unwrap();
                            cur.pending_reconcile_gen.insert("vlt_r14_rev12".into(), 1);
                            cur.pending_reconcile_vault_ids.remove("vlt_r14_rev12");
                            cur.records.insert("vlt_r14_rev12".into(), rev11_item.clone());
                            local_dir_save_index(&cache_hook, &cur).unwrap();
                        }
                        let meta_b64 = base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&rev12_item).unwrap());
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Berth-Vault-Meta: {meta_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes_srv.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&bytes_srv);
                    }
                }
            });

            // Pull 1 advances cursor=12, skips rev=12 on gen mismatch, and MUST re-queue vlt_r14_rev12!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let mid = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(mid.last_change_seq, 12);
            assert_eq!(mid.records.get("vlt_r14_rev12").map(|r| r.change_seq), Some(11));
            assert!(
                mid.pending_reconcile_vault_ids.contains("vlt_r14_rev12"),
                "generation skip past unsatisfied rev=12 must preserve pending_reconcile_vault_ids retry"
            );
            assert_eq!(
                mid.pending_reconcile_min_seq.get("vlt_r14_rev12").copied(),
                Some(12),
                "generation skip past unsatisfied rev=12 must record per-ID floor=12 so concurrent rev=11 confirmation cannot clear retry"
            );

            // Pull 2 reconciles by ID at the new generation and converges cleanly to rev=12!
            let _ = sync_berth_cloud(&paths, "berth", SyncDirection::PullOnly, false).unwrap();
            let fin = local_dir_load_index(&owner_cache).unwrap();
            assert_eq!(fin.records.get("vlt_r14_rev12").map(|r| r.change_seq), Some(12));
            assert!(!fin.pending_reconcile_vault_ids.contains("vlt_r14_rev12"));
            drop(srv);
        }

        // 3. Unix FIFO inside a cage anchor MUST fail closed immediately without blocking!
        #[cfg(unix)]
        {
            let fifo_dir = TempDir::new().unwrap();
            let fifo_path = fifo_dir.path().join("trap.jsonl");
            let status = Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .expect("spawn mkfifo");
            assert!(status.success(), "mkfifo failed");
            let started = std::time::Instant::now();
            let res = crate::sandbox::open_regular_file_under_anchor(fifo_dir.path(), &fifo_path);
            assert!(res.is_err(), "FIFO under cage anchor must be rejected");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "FIFO rejection must be immediate and non-blocking"
            );
        }
    }

    #[test]
    fn store_dir_lock_enforces_kernel_mutual_exclusion() {
        let dir = TempDir::new().unwrap();
        let lock = StoreDirLock::acquire(dir.path()).unwrap();
        // While held, a second file descriptor on the exact same lock file MUST receive WouldBlock!
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.path().join(".berth-store.lock"))
            .unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(lock);
        // Once dropped, acquisition succeeds immediately with zero stale-lock files or unlinks!
        let lock2 = StoreDirLock::acquire(dir.path()).unwrap();
        drop(lock2);
    }

    #[test]
    fn berth_cache_partitions_separate_jwt_user_from_api_key_owner() {
        let tmp = TempDir::new().unwrap();
        let paths = BerthPaths {
            config_file: tmp.path().join("cfg/berth.json"),
            state_dir: tmp.path().join("state"),
        };
        let p_jwt = berth_cache_root_for_owner(&paths, "https://berth.itachi.fans", "user:alice@example.com");
        let p_key = berth_cache_root_for_owner(&paths, "https://berth.itachi.fans", "key:deadbeef01234567");
        assert_ne!(p_jwt, p_key);
    }
}
