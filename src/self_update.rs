#![forbid(unsafe_code)]

//! Self-update and non-blocking automatic background updates for `berth` (`bh`) CLI.
//!
//! Fetches releases from GitHub Releases (`jk-zhang-meta/berth-cli` by default)
//! with automatic fallback to `github.com/.../releases/latest` redirects on API
//! rate limits, supports `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` (HTTP CONNECT +
//! SOCKS5/SOCKS5h) and `NO_PROXY`, strictly verifies SHA-256 (and Cosign when
//! `cosign` is installed), smoke-tests the candidate binary, and atomically
//! replaces the running executable under a cross-process file lock.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::berth::{BerthPaths, build_tls_client_config};

pub const DEFAULT_UPDATE_REPO: &str = "jk-zhang-meta/berth-cli";
const DEFAULT_API_BASE: &str = "https://api.github.com";
const DEFAULT_GITHUB_WEB_BASE: &str = "https://github.com";
pub const DEFAULT_CHECK_INTERVAL_HOURS: u64 = 6;
pub const MIN_CHECK_INTERVAL_HOURS: u64 = 1;
pub const MAX_CHECK_INTERVAL_HOURS: u64 = 720;
const ERROR_RETRY_BACKOFF_SECS: u64 = 15 * 60;
const SPAWN_DEBOUNCE_SECS: u64 = 30;
const INTERNAL_WORKER_ENV: &str = "BERTH_INTERNAL_AUTO_UPDATE_WORKER";
const MAX_REDIRECTS: usize = 6;
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_META_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AutoUpdateMode {
    /// Automatically check and install newer releases in the background.
    #[default]
    Auto,
    /// Check in the background and print a one-line notice when a newer release exists.
    Notify,
    /// Disable automatic background checks completely.
    Off,
}

impl AutoUpdateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Notify => "notify",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "on" | "true" | "1" | "enable" | "enabled" => Ok(Self::Auto),
            "notify" | "check" | "prompt" => Ok(Self::Notify),
            "off" | "false" | "0" | "disable" | "disabled" => Ok(Self::Off),
            other => Err(format!(
                "invalid auto-update mode {other:?} (expected: auto, notify, or off)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoUpdateConfig {
    #[serde(default)]
    pub mode: AutoUpdateMode,
    #[serde(default = "default_interval_hours")]
    pub interval_hours: u64,
}

fn default_interval_hours() -> u64 {
    DEFAULT_CHECK_INTERVAL_HOURS
}

impl Default for AutoUpdateConfig {
    fn default() -> Self {
        Self {
            mode: AutoUpdateMode::Auto,
            interval_hours: DEFAULT_CHECK_INTERVAL_HOURS,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub force: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub updated: bool,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub target: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    pub writable: bool,
    pub auto_update_mode: AutoUpdateMode,
    pub auto_update_source: String,
    pub configured_mode: AutoUpdateMode,
    pub interval_hours: u64,
    pub last_checked_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub permission_denied: bool,
    pub state_file: String,
    pub config_file: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct AutoUpdateState {
    #[serde(default)]
    last_checked_epoch: u64,
    #[serde(default)]
    next_retry_epoch: u64,
    #[serde(default)]
    last_spawned_epoch: u64,
    #[serde(default)]
    latest_version: String,
    #[serde(default)]
    last_error: String,
    #[serde(default)]
    permission_denied: bool,
    #[serde(default)]
    notified_version: String,
    #[serde(default)]
    pending_notice: String,
    #[serde(default)]
    last_updated_epoch: u64,
    #[serde(default)]
    last_updated_from: String,
    #[serde(default)]
    last_updated_to: String,
}

#[derive(Debug, Clone)]
struct UpdatePaths {
    state_file: PathBuf,
    config_file: PathBuf,
    lock_file: PathBuf,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAssets {
    pub version: String,
    pub target: String,
    pub archive_url: String,
    pub sha256_url: String,
    pub sigstore_url: Option<String>,
}

#[derive(Debug)]
enum HttpError {
    Status { status: u16, url: String },
    Other(String),
}

impl HttpError {
    fn is_rate_limit_or_transient(&self) -> bool {
        matches!(self, Self::Status { status, .. } if matches!(*status, 403 | 429 | 500..=599))
    }

    fn into_message(self) -> String {
        match self {
            Self::Status { status, url } => format!("GET {url} returned HTTP {status}"),
            Self::Other(msg) => msg,
        }
    }
}

/// Detect the dist.yml release target triple for the current platform.
pub fn current_target_triple() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Err(
            "Intel macOS (x86_64) is not supported; Berth requires Apple Silicon (arm64) or Linux/WSL2"
                .to_string(),
        ),
        (os, arch) => Err(format!("unsupported platform for self-update: {os}/{arch}")),
    }
}

/// Parse a SemVer triple `major.minor.patch` (ignoring leading `v` and any `-pre`/`+build`).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+', ' ']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Return true iff `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Normalize a user-supplied release tag/version (e.g., `2.3.0` or `v2.3.0` -> `v2.3.0`).
pub fn normalize_release_tag(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(format!("invalid release version/tag: {raw:?}"));
    }
    let clean = trimmed.trim_start_matches('v');
    if parse_semver(clean).is_none() {
        return Err(format!(
            "invalid release version {raw:?} (expected SemVer like v2.3.0 or 2.3.0)"
        ));
    }
    Ok(format!("v{clean}"))
}

/// Parse the first 64-character hex SHA-256 token from a `.sha256` file.
pub fn parse_sha256_file(contents: &str) -> Result<String, String> {
    let token = contents
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid sha256 checksum file: {contents:?}"));
    }
    Ok(token)
}

fn env_var(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

fn update_repo() -> String {
    env_var("BERTH_UPDATE_REPO")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_REPO.to_string())
}

fn api_base() -> String {
    env_var("BERTH_UPDATE_API_BASE")
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_API_BASE.to_string())
}

fn github_web_base() -> String {
    env_var("BERTH_UPDATE_WEB_BASE")
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_WEB_BASE.to_string())
}

fn github_token() -> Option<String> {
    env_var("BERTH_UPDATE_TOKEN")
        .or_else(|| env_var("GITHUB_TOKEN"))
        .or_else(|| env_var("GH_TOKEN"))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn update_paths() -> Option<UpdatePaths> {
    if let Some(p) = env_var("BERTH_UPDATE_STATE_PATH") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            let state_file = PathBuf::from(trimmed);
            let dir = state_file
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            return Some(UpdatePaths {
                config_file: dir.join("update-config.json"),
                lock_file: dir.join("update.lock"),
                state_file,
            });
        }
    }
    let state_dir = BerthPaths::from_env().state_dir;
    Some(UpdatePaths {
        state_file: state_dir.join("update-check.json"),
        config_file: state_dir.join("update-config.json"),
        lock_file: state_dir.join("update.lock"),
    })
}

fn read_json_or_default<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> T {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("cannot determine parent directory of {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("create directory {}: {e}", parent.display()))?;
    let json = serde_json::to_string_pretty(value).map_err(|e| format!("serialize json: {e}"))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".berth-update-json-")
        .tempfile_in(parent)
        .map_err(|e| format!("create temp file in {}: {e}", parent.display()))?;
    tmp.write_all(json.as_bytes())
        .and_then(|_| tmp.flush())
        .map_err(|e| format!("write temp file for {}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("persist {}: {}", path.display(), e.error))?;
    Ok(())
}

fn read_config(path: &Path) -> AutoUpdateConfig {
    let mut cfg: AutoUpdateConfig = read_json_or_default(path);
    cfg.interval_hours = clamp_interval_hours(cfg.interval_hours);
    cfg
}

fn clamp_interval_hours(hours: u64) -> u64 {
    hours.clamp(MIN_CHECK_INTERVAL_HOURS, MAX_CHECK_INTERVAL_HOURS)
}

fn read_state(path: &Path) -> AutoUpdateState {
    read_json_or_default(path)
}

fn write_state_best_effort(path: &Path, state: &AutoUpdateState) {
    let _ = write_json_atomic(path, state);
}

fn is_env_truthy(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
}

fn is_env_falsy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no" | "disable" | "disabled"
    )
}

fn resolve_effective_auto_update_with<F>(
    config: &AutoUpdateConfig,
    get_env: F,
) -> (AutoUpdateMode, &'static str, u64)
where
    F: Fn(&str) -> Option<String>,
{
    let interval_hours = get_env("BERTH_UPDATE_INTERVAL_HOURS")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(clamp_interval_hours)
        .unwrap_or_else(|| clamp_interval_hours(config.interval_hours));

    for key in ["BERTH_NO_AUTO_UPDATE", "CI"] {
        if let Some(val) = get_env(key)
            && is_env_truthy(&val)
        {
            return (AutoUpdateMode::Off, "env", interval_hours);
        }
    }
    if let Some(val) = get_env("AGS_UPDATE_CHECK")
        && is_env_falsy(&val)
    {
        return (AutoUpdateMode::Off, "env", interval_hours);
    }
    if let Some(val) = get_env("BERTH_AUTO_UPDATE")
        && let Ok(mode) = AutoUpdateMode::parse(&val)
    {
        return (mode, "env", interval_hours);
    }
    (config.mode, "config", interval_hours)
}

struct UpdateLockGuard(File);

impl Drop for UpdateLockGuard {
    fn drop(&mut self) {
        // Explicit `LOCK_UN` releases the advisory lock immediately even if a sibling
        // thread is mid-fork before CLOEXEC closes the inherited file descriptor.
        let _ = self.0.unlock();
    }
}

fn acquire_lock_nonblocking(lock_path: &Path) -> Result<Option<UpdateLockGuard>, String> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create lock dir {}: {e}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(UpdateLockGuard(file))),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(format!("lock {}: {e}", lock_path.display())),
    }
}

fn acquire_lock_with_wait(
    lock_path: &Path,
    wait_timeout: Duration,
) -> Result<UpdateLockGuard, String> {
    let deadline = Instant::now() + wait_timeout;
    loop {
        if let Some(lock) = acquire_lock_nonblocking(lock_path)? {
            return Ok(lock);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "another berth update is currently in progress (lock: {})",
                lock_path.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn check_executable_writable(exe_path: &Path) -> Result<(), (bool, String)> {
    let parent = exe_path.parent().ok_or_else(|| {
        (
            false,
            format!(
                "cannot determine parent directory of {}",
                exe_path.display()
            ),
        )
    })?;
    match tempfile::Builder::new()
        .prefix(".berth-update-probe-")
        .tempfile_in(parent)
    {
        Ok(_probe) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err((
            true,
            format!(
                "permission denied writing to {} — re-run with `sudo bh update` or install berth under ~/.local/bin",
                parent.display()
            ),
        )),
        Err(e) => Err((false, format!("cannot write to {}: {e}", parent.display()))),
    }
}

/// Inspect current update configuration, install target, and cached status without network I/O.
pub fn get_update_status() -> UpdateStatus {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let target = current_target_triple()
        .map(str::to_string)
        .unwrap_or_else(|_| format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH));
    let repo = update_repo();
    let exe_path = resolve_current_exe().ok();
    let writable = exe_path
        .as_deref()
        .map(|p| check_executable_writable(p).is_ok())
        .unwrap_or(false);
    let paths = update_paths();
    let config = paths
        .as_ref()
        .map(|p| read_config(&p.config_file))
        .unwrap_or_default();
    let state = paths
        .as_ref()
        .map(|p| read_state(&p.state_file))
        .unwrap_or_default();
    let (effective_mode, source, interval_hours) =
        resolve_effective_auto_update_with(&config, env_var);
    let latest_version = if state.latest_version.is_empty() {
        None
    } else {
        Some(state.latest_version.clone())
    };
    let update_available = latest_version
        .as_deref()
        .map(|v| is_newer_version(&current, v))
        .unwrap_or(false);

    UpdateStatus {
        current_version: current,
        target,
        repo,
        executable: exe_path.map(|p| p.display().to_string()),
        writable,
        auto_update_mode: effective_mode,
        auto_update_source: source.to_string(),
        configured_mode: config.mode,
        interval_hours,
        last_checked_epoch: state.last_checked_epoch,
        latest_version,
        update_available,
        last_updated_epoch: (state.last_updated_epoch > 0).then_some(state.last_updated_epoch),
        last_updated_from: (!state.last_updated_from.is_empty()).then_some(state.last_updated_from),
        last_updated_to: (!state.last_updated_to.is_empty()).then_some(state.last_updated_to),
        last_error: (!state.last_error.is_empty()).then_some(state.last_error),
        permission_denied: state.permission_denied,
        state_file: paths
            .as_ref()
            .map(|p| p.state_file.display().to_string())
            .unwrap_or_default(),
        config_file: paths
            .as_ref()
            .map(|p| p.config_file.display().to_string())
            .unwrap_or_default(),
    }
}

/// Persist auto-update mode and/or check interval in `update-config.json`.
pub fn configure_auto_update(
    mode: Option<AutoUpdateMode>,
    interval_hours: Option<u64>,
) -> Result<UpdateStatus, String> {
    if let Some(h) = interval_hours
        && !(MIN_CHECK_INTERVAL_HOURS..=MAX_CHECK_INTERVAL_HOURS).contains(&h)
    {
        return Err(format!(
            "interval-hours must be between {MIN_CHECK_INTERVAL_HOURS} and {MAX_CHECK_INTERVAL_HOURS} (got {h})"
        ));
    }
    let paths = update_paths().ok_or_else(|| "cannot resolve berth state directory".to_string())?;
    let mut cfg = read_config(&paths.config_file);
    if let Some(m) = mode {
        cfg.mode = m;
    }
    if let Some(h) = interval_hours {
        cfg.interval_hours = h;
    }
    write_json_atomic(&paths.config_file, &cfg)?;
    Ok(get_update_status())
}

/// Run explicit `bh update` / `bh self-update` (backwards-compatible entry point).
pub fn run_update(check_only: bool, force: bool) -> Result<UpdateCheckResult, String> {
    run_update_with_options(UpdateOptions {
        check_only,
        force,
        version: None,
    })
}

/// Run explicit `bh update` / `bh self-update` with full options (`--check`, `--force`, `--version`).
pub fn run_update_with_options(opts: UpdateOptions) -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let target = current_target_triple()?.to_string();
    let repo = update_repo();
    let base = api_base();
    let web_base = github_web_base();
    let requested_tag = match opts.version.as_deref() {
        Some(raw) => Some(normalize_release_tag(raw)?),
        None => None,
    };

    let paths = update_paths();
    let _lock = match (&paths, opts.check_only) {
        (Some(p), false) => Some(acquire_lock_with_wait(
            &p.lock_file,
            Duration::from_secs(5),
        )?),
        _ => None,
    };

    let assets = fetch_release(
        &base,
        &web_base,
        &repo,
        &target,
        requested_tag.as_deref(),
        Duration::from_secs(15),
    )?;
    let available = is_newer_version(&current, &assets.version);
    let now = now_unix_secs();

    if requested_tag.is_none()
        && let Some(ref p) = paths
    {
        let mut state = read_state(&p.state_file);
        state.last_checked_epoch = now;
        state.next_retry_epoch = 0;
        state.latest_version = assets.version.clone();
        state.last_error.clear();
        write_state_best_effort(&p.state_file, &state);
    }

    if opts.check_only {
        return Ok(UpdateCheckResult {
            current_version: current,
            latest_version: assets.version,
            update_available: available,
            updated: false,
            target,
            sha256: None,
            executable: None,
            message: Some(if available {
                "A newer berth release is available; run `bh update` to install.".to_string()
            } else {
                "berth is already up to date.".to_string()
            }),
        });
    }

    let should_install = opts.force || requested_tag.is_some() || available;
    if !should_install {
        return Ok(UpdateCheckResult {
            current_version: current,
            latest_version: assets.version,
            update_available: false,
            updated: false,
            target,
            sha256: None,
            executable: None,
            message: Some("berth is already up to date.".to_string()),
        });
    }

    let exe_path = resolve_current_exe()?;
    if let Err((_, msg)) = check_executable_writable(&exe_path) {
        return Err(msg);
    }

    let sha = download_verify_and_install(&assets, &repo, &exe_path, Duration::from_secs(60))?;
    if let Some(ref p) = paths {
        let mut state = read_state(&p.state_file);
        state.last_updated_epoch = now_unix_secs();
        state.last_updated_from = current.clone();
        state.last_updated_to = assets.version.clone();
        state.last_error.clear();
        state.permission_denied = false;
        state.pending_notice.clear();
        state.notified_version = assets.version.clone();
        write_state_best_effort(&p.state_file, &state);
    }

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: assets.version,
        update_available: available,
        updated: true,
        target,
        sha256: Some(sha),
        executable: Some(exe_path.display().to_string()),
        message: Some("berth updated successfully.".to_string()),
    })
}

/// Zero-latency startup hook for interactive CLI commands.
///
/// Never performs network I/O on the foreground thread:
/// 1. Surfaces any one-time notice recorded by a completed background update.
/// 2. When the configured check interval has elapsed, spawns a detached
///    `berth __auto-update` child process (reaped asynchronously to avoid zombies).
pub fn maybe_auto_update_on_startup(json_mode: bool) {
    if json_mode || env_var(INTERNAL_WORKER_ENV).as_deref() == Some("1") {
        return;
    }
    let Some(paths) = update_paths() else {
        return;
    };
    let config = read_config(&paths.config_file);
    let (mode, _, interval_hours) = resolve_effective_auto_update_with(&config, env_var);
    let current = env!("CARGO_PKG_VERSION");
    let now = now_unix_secs();
    let mut state = read_state(&paths.state_file);
    let mut state_dirty = false;

    if !state.pending_notice.is_empty() {
        eprintln!("{}", state.pending_notice);
        state.pending_notice.clear();
        state_dirty = true;
    } else if (matches!(mode, AutoUpdateMode::Notify)
        || (matches!(mode, AutoUpdateMode::Auto) && state.permission_denied))
        && !state.latest_version.is_empty()
        && is_newer_version(current, &state.latest_version)
        && state.notified_version != state.latest_version
    {
        let latest = state.latest_version.trim_start_matches('v');
        if state.permission_denied {
            eprintln!(
                "berth: new version v{latest} available (current v{current}); install directory requires elevated privileges — run `sudo bh update`."
            );
        } else {
            eprintln!(
                "berth: new version v{latest} available (current v{current}); run `bh update` to upgrade."
            );
        }
        state.notified_version = state.latest_version.clone();
        state_dirty = true;
    }

    if mode == AutoUpdateMode::Off {
        if state_dirty {
            write_state_best_effort(&paths.state_file, &state);
        }
        return;
    }

    let interval_secs = interval_hours.saturating_mul(3600);
    let due_by_ttl = state.last_checked_epoch == 0
        || now.saturating_sub(state.last_checked_epoch) >= interval_secs;
    let allowed_by_backoff = state.next_retry_epoch == 0 || now >= state.next_retry_epoch;
    let allowed_by_debounce = now.saturating_sub(state.last_spawned_epoch) >= SPAWN_DEBOUNCE_SECS;

    if due_by_ttl
        && allowed_by_backoff
        && allowed_by_debounce
        && let Ok(exe_path) = resolve_current_exe()
        && exe_path.exists()
    {
        state.last_spawned_epoch = now;
        write_state_best_effort(&paths.state_file, &state);
        state_dirty = false;

        if let Ok(mut child) = Command::new(&exe_path)
            .arg("__auto-update")
            .env(INTERNAL_WORKER_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            // Reap the short-lived updater child asynchronously so long-running
            // commands (`bh claude` / `bh codex`) never retain a zombie child.
            let _ = std::thread::Builder::new()
                .name("berth-update-reaper".to_string())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }

    if state_dirty {
        write_state_best_effort(&paths.state_file, &state);
    }
}

/// Detached background worker executed via hidden `berth __auto-update`.
///
/// Acquires a non-blocking cross-process lock, re-checks TTL, fetches latest release,
/// verifies SHA-256 (and Cosign if installed), smoke-tests the candidate binary, and
/// atomically installs it while recording a one-time notice for the next invocation.
pub fn run_auto_update_worker() {
    let Some(paths) = update_paths() else {
        return;
    };
    let config = read_config(&paths.config_file);
    let (mode, _, interval_hours) = resolve_effective_auto_update_with(&config, env_var);
    if mode == AutoUpdateMode::Off {
        return;
    }

    let Ok(Some(_lock)) = acquire_lock_nonblocking(&paths.lock_file) else {
        return;
    };

    let now = now_unix_secs();
    let interval_secs = interval_hours.saturating_mul(3600);
    let mut state = read_state(&paths.state_file);

    if state.next_retry_epoch > 0 && now < state.next_retry_epoch {
        return;
    }
    if state.last_checked_epoch > 0 && now.saturating_sub(state.last_checked_epoch) < interval_secs
    {
        return;
    }

    let Ok(target) = current_target_triple() else {
        return;
    };
    let current = env!("CARGO_PKG_VERSION");
    let repo = update_repo();
    let base = api_base();
    let web_base = github_web_base();

    match fetch_release(
        &base,
        &web_base,
        &repo,
        target,
        None,
        Duration::from_secs(8),
    ) {
        Ok(assets) => {
            state.last_checked_epoch = now;
            state.next_retry_epoch = 0;
            state.latest_version = assets.version.clone();
            state.last_error.clear();

            if !is_newer_version(current, &assets.version) {
                state.permission_denied = false;
                write_state_best_effort(&paths.state_file, &state);
                return;
            }

            if mode == AutoUpdateMode::Notify {
                write_state_best_effort(&paths.state_file, &state);
                return;
            }

            let Ok(exe_path) = resolve_current_exe() else {
                write_state_best_effort(&paths.state_file, &state);
                return;
            };
            if let Err((is_perm, msg)) = check_executable_writable(&exe_path) {
                state.permission_denied = is_perm;
                state.last_error = msg;
                write_state_best_effort(&paths.state_file, &state);
                return;
            }

            match download_verify_and_install(&assets, &repo, &exe_path, Duration::from_secs(45)) {
                Ok(_) => {
                    let latest = assets.version.trim_start_matches('v').to_string();
                    state.permission_denied = false;
                    state.last_error.clear();
                    state.last_updated_epoch = now_unix_secs();
                    state.last_updated_from = current.to_string();
                    state.last_updated_to = latest.clone();
                    state.notified_version = latest.clone();
                    state.pending_notice = format!("berth: auto-updated v{current} -> v{latest}");
                    write_state_best_effort(&paths.state_file, &state);
                }
                Err(err) => {
                    state.last_error = err;
                    state.next_retry_epoch = now.saturating_add(ERROR_RETRY_BACKOFF_SECS);
                    write_state_best_effort(&paths.state_file, &state);
                }
            }
        }
        Err(err) => {
            state.last_error = err;
            state.next_retry_epoch = now.saturating_add(ERROR_RETRY_BACKOFF_SECS);
            write_state_best_effort(&paths.state_file, &state);
        }
    }
}

fn resolve_current_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("resolve current executable: {e}"))?;
    let resolved = fs::canonicalize(&exe).unwrap_or(exe);
    if resolved
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(" (deleted)"))
    {
        return Err(
            "current berth binary was already replaced by another process; re-run your command"
                .to_string(),
        );
    }
    Ok(resolved)
}

fn deterministic_github_assets(
    web_base: &str,
    repo: &str,
    tag: &str,
    target: &str,
) -> ReleaseAssets {
    let base = web_base.trim_end_matches('/');
    let archive_name = format!("berth-{target}.tar.xz");
    ReleaseAssets {
        version: tag.trim_start_matches('v').to_string(),
        target: target.to_string(),
        archive_url: format!("{base}/{repo}/releases/download/{tag}/{archive_name}"),
        sha256_url: format!("{base}/{repo}/releases/download/{tag}/{archive_name}.sha256"),
        sigstore_url: Some(format!(
            "{base}/{repo}/releases/download/{tag}/{archive_name}.sigstore.json"
        )),
    }
}

/// Fetch release metadata from GitHub Releases API, falling back to `github.com/.../releases/latest`
/// 302 redirects if the unauthenticated GitHub REST API is rate-limited (HTTP 403/429).
pub fn fetch_latest_release(
    api_base: &str,
    repo: &str,
    target: &str,
    timeout: Duration,
) -> Result<ReleaseAssets, String> {
    fetch_release(api_base, &github_web_base(), repo, target, None, timeout)
}

pub fn fetch_release(
    api_base: &str,
    web_base: &str,
    repo: &str,
    target: &str,
    requested_tag: Option<&str>,
    timeout: Duration,
) -> Result<ReleaseAssets, String> {
    let url = match requested_tag {
        Some(tag) => format!(
            "{}/repos/{repo}/releases/tags/{tag}",
            api_base.trim_end_matches('/')
        ),
        None => format!(
            "{}/repos/{repo}/releases/latest",
            api_base.trim_end_matches('/')
        ),
    };
    let mut headers = vec![
        (
            "Accept".to_string(),
            "application/vnd.github+json".to_string(),
        ),
        (
            "User-Agent".to_string(),
            format!("berth-cli/{}", env!("CARGO_PKG_VERSION")),
        ),
    ];
    if let Some(tok) = github_token() {
        headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
    }

    match http_get_bytes(&url, &headers, timeout, MAX_META_BYTES) {
        Ok(body) => parse_github_release_assets(&body, target),
        Err(err) if err.is_rate_limit_or_transient() => {
            if let Some(tag) = requested_tag {
                Ok(deterministic_github_assets(web_base, repo, tag, target))
            } else {
                fetch_latest_via_web_redirect(web_base, repo, target, timeout)
            }
        }
        Err(err) => Err(err.into_message()),
    }
}

fn parse_github_release_assets(body: &[u8], target: &str) -> Result<ReleaseAssets, String> {
    let rel: GithubRelease =
        serde_json::from_slice(body).map_err(|e| format!("parse GitHub release JSON: {e}"))?;

    let archive_name = format!("berth-{target}.tar.xz");
    let sha_name = format!("{archive_name}.sha256");
    let sig_name = format!("{archive_name}.sigstore.json");

    let archive_url = rel
        .assets
        .iter()
        .find(|a| a.name == archive_name)
        .map(|a| a.browser_download_url.clone())
        .ok_or_else(|| format!("release {} missing asset {archive_name}", rel.tag_name))?;
    let sha256_url = rel
        .assets
        .iter()
        .find(|a| a.name == sha_name)
        .map(|a| a.browser_download_url.clone())
        .ok_or_else(|| format!("release {} missing checksum asset {sha_name}", rel.tag_name))?;
    let sigstore_url = rel
        .assets
        .iter()
        .find(|a| a.name == sig_name)
        .map(|a| a.browser_download_url.clone());

    Ok(ReleaseAssets {
        version: rel.tag_name.trim_start_matches('v').to_string(),
        target: target.to_string(),
        archive_url,
        sha256_url,
        sigstore_url,
    })
}

fn fetch_latest_via_web_redirect(
    web_base: &str,
    repo: &str,
    target: &str,
    timeout: Duration,
) -> Result<ReleaseAssets, String> {
    let url = format!("{}/{repo}/releases/latest", web_base.trim_end_matches('/'));
    let ua = vec![(
        "User-Agent".to_string(),
        format!("berth-cli/{}", env!("CARGO_PKG_VERSION")),
    )];
    let parsed = parse_http_url(&url)
        .map_err(HttpError::Other)
        .map_err(HttpError::into_message)?;
    let (status, location, _) =
        http_get_once(&parsed, &ua, timeout, MAX_META_BYTES).map_err(HttpError::into_message)?;
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(format!(
            "GitHub web redirect fallback for {url} returned HTTP {status}"
        ));
    }
    let loc = location.ok_or_else(|| format!("GitHub redirect {url} missing Location header"))?;
    if parsed.https && loc.starts_with("http://") {
        return Err(format!(
            "refusing HTTPS -> HTTP downgrade redirect ({url} -> {loc})"
        ));
    }
    let tag = extract_tag_from_release_location(&loc)
        .ok_or_else(|| format!("could not extract release tag from redirect Location: {loc:?}"))?;
    Ok(deterministic_github_assets(web_base, repo, &tag, target))
}

fn extract_tag_from_release_location(location: &str) -> Option<String> {
    let path_only = location.split(['?', '#']).next().unwrap_or(location);
    let idx = path_only.rfind("/releases/tag/")?;
    let tag = path_only[idx + "/releases/tag/".len()..].trim_matches('/');
    if tag.is_empty() || tag.contains('/') {
        return None;
    }
    Some(tag.to_string())
}

pub fn download_verify_and_install(
    assets: &ReleaseAssets,
    repo: &str,
    exe_path: &Path,
    timeout: Duration,
) -> Result<String, String> {
    if let Err((_, msg)) = check_executable_writable(exe_path) {
        return Err(msg);
    }

    let ua = vec![(
        "User-Agent".to_string(),
        format!("berth-cli/{}", env!("CARGO_PKG_VERSION")),
    )];
    let sha_bytes = http_get_bytes(&assets.sha256_url, &ua, timeout, MAX_META_BYTES)
        .map_err(HttpError::into_message)?;
    let sha_text = String::from_utf8_lossy(&sha_bytes);
    let expected_sha = parse_sha256_file(&sha_text)?;

    let archive_bytes = http_get_bytes(&assets.archive_url, &ua, timeout, MAX_ARCHIVE_BYTES)
        .map_err(HttpError::into_message)?;
    let actual_sha = format!("{:x}", Sha256::digest(&archive_bytes));
    if actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_sha}, got {actual_sha}",
            assets.archive_url
        ));
    }

    let parent_dir = exe_path.parent().ok_or_else(|| {
        format!(
            "cannot determine parent directory of {}",
            exe_path.display()
        )
    })?;
    let tmp_dir = tempfile::Builder::new()
        .prefix(".berth-update-")
        .tempdir_in(parent_dir)
        .map_err(|e| format!("create temp dir in {}: {e}", parent_dir.display()))?;

    let archive_path = tmp_dir.path().join("berth.tar.xz");
    fs::write(&archive_path, &archive_bytes)
        .map_err(|e| format!("write downloaded archive: {e}"))?;

    // Optional Cosign verification when `cosign` is installed locally.
    let skip_cosign = env_var("BERTH_UPDATE_SKIP_COSIGN")
        .map(|v| is_env_truthy(&v))
        .unwrap_or(false);
    if !skip_cosign
        && let Some(sig_url) = assets.sigstore_url.as_deref()
        && which::which("cosign").is_ok()
    {
        let sig_bytes = http_get_bytes(sig_url, &ua, timeout, MAX_META_BYTES)
            .map_err(HttpError::into_message)?;
        let sig_path = tmp_dir.path().join("berth.tar.xz.sigstore.json");
        fs::write(&sig_path, &sig_bytes).map_err(|e| format!("write sigstore bundle: {e}"))?;
        let identity =
            format!("^https://github.com/{repo}/.github/workflows/dist.yml@refs/tags/.*$");
        let status = Command::new("cosign")
            .args([
                "verify-blob",
                "--bundle",
                sig_path.to_str().unwrap_or(""),
                "--certificate-identity-regexp",
                &identity,
                "--certificate-oidc-issuer",
                "https://token.actions.githubusercontent.com",
                archive_path.to_str().unwrap_or(""),
            ])
            .output()
            .map_err(|e| format!("run cosign verify-blob: {e}"))?;
        if !status.status.success() {
            return Err(format!(
                "cosign signature verification failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            ));
        }
    }

    let extract_status = Command::new("tar")
        .args(["-xJf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(tmp_dir.path())
        .arg("berth")
        .output()
        .map_err(|e| format!("extract archive via tar: {e}"))?;
    if !extract_status.status.success() {
        return Err(format!(
            "tar extract failed: {}",
            String::from_utf8_lossy(&extract_status.stderr).trim()
        ));
    }

    let candidate_path = tmp_dir.path().join("berth");
    #[cfg(unix)]
    {
        let mode = fs::metadata(exe_path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
            .filter(|m| (*m & 0o111) != 0)
            .unwrap_or(0o755);
        fs::set_permissions(&candidate_path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod extracted binary: {e}"))?;
    }

    // Smoke-check the candidate binary before replacing the live executable.
    let smoke = Command::new(&candidate_path)
        .arg("--version")
        .env(INTERNAL_WORKER_ENV, "1")
        .env("BERTH_NO_AUTO_UPDATE", "1")
        .env("AGS_UPDATE_CHECK", "0")
        .output()
        .map_err(|e| format!("smoke-check candidate binary: {e}"))?;
    if !smoke.status.success() {
        return Err(format!(
            "candidate binary failed --version smoke check (status {})",
            smoke.status
        ));
    }
    let smoke_stdout = String::from_utf8_lossy(&smoke.stdout);
    let expected_ver = assets.version.trim_start_matches('v');
    if !smoke_stdout.trim_start().starts_with("berth ") || !smoke_stdout.contains(expected_ver) {
        return Err(format!(
            "candidate binary --version output {:?} did not match expected berth {expected_ver}",
            smoke_stdout.trim()
        ));
    }

    fs::rename(&candidate_path, exe_path).map_err(|e| {
        format!(
            "replace executable {} -> {}: {e}",
            candidate_path.display(),
            exe_path.display()
        )
    })?;

    Ok(actual_sha)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyKind {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyConfig {
    kind: ProxyKind,
    host: String,
    port: u16,
    userinfo: Option<(String, String)>,
}

fn parse_host_port(authority: &str, default_port: u16, raw: &str) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("unterminated IPv6 host in URL: {raw}"))?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {raw}"))?
        } else {
            return Err(format!("invalid authority in URL: {raw}"));
        };
        if host.is_empty() {
            return Err(format!("empty host in URL: {raw}"));
        }
        return Ok((host.to_string(), port));
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in URL: {raw}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(format!("empty host in URL: {raw}"));
    }
    Ok((host, port))
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {raw}"));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_host_port(authority, if https { 443 } else { 80 }, raw)?;
    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn format_host_header(host: &str, port: u16, https: bool) -> String {
    let default_port = if https { 443 } else { 80 };
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

fn parse_proxy_url(raw: &str) -> Result<ProxyConfig, String> {
    let trimmed = raw.trim();
    let (kind, default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (ProxyKind::Http, 8080, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5h://") {
        (ProxyKind::Socks5, 1080, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5://") {
        (ProxyKind::Socks5, 1080, r)
    } else if !trimmed.contains("://") {
        (ProxyKind::Http, 8080, trimmed)
    } else {
        return Err("unsupported proxy scheme (supported: http://, socks5://, socks5h://)".into());
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => {
            let (u, p) = ui.split_once(':').unwrap_or((ui, ""));
            let user = urlencoding::decode(u)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| u.to_string());
            let pass = urlencoding::decode(p)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| p.to_string());
            (Some((user, pass)), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_host_port(hostport, default_port, "<proxy>")?;
    Ok(ProxyConfig {
        kind,
        host,
        port,
        userinfo,
    })
}

fn host_matches_no_proxy(host: &str, no_proxy: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    for entry in no_proxy.split(',') {
        let rule = entry.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        // Strip optional :port on non-IPv6 rules.
        let rule_host = if let Some(rest) = rule.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else if rule.matches(':').count() == 1 {
            rule.split(':').next().unwrap_or(&rule)
        } else {
            rule.as_str()
        };
        let suffix = rule_host.trim_start_matches('.');
        if h == suffix || h.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

fn resolve_proxy_with<F>(url: &ParsedUrl, get_env: F) -> Result<Option<ProxyConfig>, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(no_proxy) = get_env("NO_PROXY").or_else(|| get_env("no_proxy"))
        && host_matches_no_proxy(&url.host, &no_proxy)
    {
        return Ok(None);
    }
    let keys: &[&str] = if url.https {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    for key in keys {
        if let Some(val) = get_env(key)
            && !val.trim().is_empty()
        {
            return parse_proxy_url(&val).map(Some);
        }
    }
    Ok(None)
}

fn connect_tcp_any(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no address resolved for {host}:{port}"));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "connect {host}:{port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "failed".into())
    ))
}

fn proxy_basic_auth_header(userinfo: Option<&(String, String)>) -> Option<String> {
    let (user, pass) = userinfo?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Proxy-Authorization: Basic {encoded}\r\n"))
}

fn open_http_connect_tunnel(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = connect_tcp_any(&proxy.host, proxy.port, timeout)?;
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_basic_auth_header(proxy.userinfo.as_ref()) {
        req.push_str(&auth);
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("proxy CONNECT write ({}:{}): {e}", proxy.host, proxy.port))?;

    // Read response header byte-by-byte so we never over-read TLS bytes into a BufReader buffer.
    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).map_err(|e| {
            format!(
                "proxy CONNECT response ({}:{}): {e}",
                proxy.host, proxy.port
            )
        })?;
        header_buf.push(byte[0]);
        if header_buf.len() > 16 * 1024 {
            return Err(format!(
                "proxy CONNECT response headers too large ({}:{})",
                proxy.host, proxy.port
            ));
        }
    }
    let header_str = String::from_utf8_lossy(&header_buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed proxy CONNECT status: {status_line:?}"))?;
    if status != 200 {
        return Err(format!(
            "proxy {}:{} rejected CONNECT to {authority} with HTTP {status}",
            proxy.host, proxy.port
        ));
    }
    Ok(stream)
}

fn open_socks5_tunnel(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = connect_tcp_any(&proxy.host, proxy.port, timeout)?;
    if let Some((user, pass)) = proxy.userinfo.as_ref() {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .map_err(|e| format!("socks5 greeting write: {e}"))?;
        let mut method_resp = [0u8; 2];
        stream
            .read_exact(&mut method_resp)
            .map_err(|e| format!("socks5 greeting read: {e}"))?;
        if method_resp[0] != 0x05 {
            return Err("socks5 proxy returned invalid version".into());
        }
        match method_resp[1] {
            0x00 => {}
            0x02 => {
                if user.len() > 255 || pass.len() > 255 {
                    return Err("socks5 credentials exceed 255 bytes".into());
                }
                let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                auth.push(0x01);
                auth.push(user.len() as u8);
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream
                    .write_all(&auth)
                    .map_err(|e| format!("socks5 auth write: {e}"))?;
                let mut auth_resp = [0u8; 2];
                stream
                    .read_exact(&mut auth_resp)
                    .map_err(|e| format!("socks5 auth read: {e}"))?;
                if auth_resp[1] != 0x00 {
                    return Err("socks5 username/password authentication rejected".into());
                }
            }
            other => {
                return Err(format!(
                    "socks5 proxy selected unsupported auth method {other:#x}"
                ));
            }
        }
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("socks5 greeting write: {e}"))?;
        let mut method_resp = [0u8; 2];
        stream
            .read_exact(&mut method_resp)
            .map_err(|e| format!("socks5 greeting read: {e}"))?;
        if method_resp != [0x05, 0x00] {
            return Err(format!(
                "socks5 proxy rejected no-auth greeting ({:?})",
                method_resp
            ));
        }
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(format!("socks5 target host too long: {target_host}"));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .and_then(|_| stream.flush())
        .map_err(|e| format!("socks5 connect write: {e}"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("socks5 connect reply read: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!(
            "socks5 CONNECT failed with reply code {:#x}",
            hdr[1]
        ));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| format!("socks5 bind domain len read: {e}"))?;
            usize::from(len[0]) + 2
        }
        atyp => return Err(format!("socks5 unknown bind ATYP {atyp:#x}")),
    };
    let mut discard = vec![0u8; skip_len];
    stream
        .read_exact(&mut discard)
        .map_err(|e| format!("socks5 bind addr read: {e}"))?;
    Ok(stream)
}

fn http_get_bytes(
    initial_url: &str,
    headers: &[(String, String)],
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    http_get_bytes_with_env(initial_url, headers, timeout, max_bytes, env_var)
}

fn resolve_redirect_url(
    parsed: &ParsedUrl,
    current_url: &str,
    loc: &str,
) -> Result<(String, ParsedUrl), String> {
    let next_url = if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else if loc.starts_with('/') {
        let scheme = if parsed.https { "https" } else { "http" };
        let host_hdr = format_host_header(&parsed.host, parsed.port, parsed.https);
        format!("{scheme}://{host_hdr}{loc}")
    } else {
        return Err(format!("unsupported redirect Location: {loc:?}"));
    };
    let next_parsed = parse_http_url(&next_url)?;
    if parsed.https && !next_parsed.https {
        return Err(format!(
            "refusing HTTPS -> HTTP downgrade redirect ({current_url} -> {next_url})"
        ));
    }
    Ok((next_url, next_parsed))
}

fn http_get_bytes_with_env<F>(
    initial_url: &str,
    headers: &[(String, String)],
    timeout: Duration,
    max_bytes: usize,
    get_env: F,
) -> Result<Vec<u8>, HttpError>
where
    F: Fn(&str) -> Option<String> + Copy,
{
    let mut current_url = initial_url.to_string();
    let mut cur_headers = headers.to_vec();

    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url).map_err(HttpError::Other)?;
        let (status, location, body) =
            http_get_once_with_env(&parsed, &cur_headers, timeout, max_bytes, get_env)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = location.ok_or_else(|| {
                HttpError::Other(format!("HTTP {status} without Location header"))
            })?;
            let (next_url, next_parsed) =
                resolve_redirect_url(&parsed, &current_url, &loc).map_err(HttpError::Other)?;
            // Strip Authorization header on cross-origin redirects (e.g., api.github.com -> objects.githubusercontent.com).
            if next_parsed.host != parsed.host
                || next_parsed.port != parsed.port
                || next_parsed.https != parsed.https
            {
                cur_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Authorization"));
            }
            current_url = next_url;
            continue;
        }
        if status != 200 {
            return Err(HttpError::Status {
                status,
                url: current_url,
            });
        }
        return Ok(body);
    }
    Err(HttpError::Other(format!(
        "too many redirects fetching {initial_url}"
    )))
}

fn http_get_once(
    url: &ParsedUrl,
    headers: &[(String, String)],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, Option<String>, Vec<u8>), HttpError> {
    http_get_once_with_env(url, headers, timeout, max_bytes, env_var)
}

fn http_get_once_with_env<F>(
    url: &ParsedUrl,
    headers: &[(String, String)],
    timeout: Duration,
    max_bytes: usize,
    get_env: F,
) -> Result<(u16, Option<String>, Vec<u8>), HttpError>
where
    F: Fn(&str) -> Option<String>,
{
    let proxy = resolve_proxy_with(url, get_env).map_err(HttpError::Other)?;
    let host_header = format_host_header(&url.host, url.port, url.https);

    // Plain HTTP via HTTP proxy uses absolute-URI form instead of CONNECT.
    if !url.https
        && let Some(ref p) = proxy
        && p.kind == ProxyKind::Http
    {
        let mut tcp = connect_tcp_any(&p.host, p.port, timeout).map_err(HttpError::Other)?;
        let abs_uri = format!("http://{host_header}{}", url.path_and_query);
        let mut req = format!(
            "GET {abs_uri} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
        );
        if let Some(auth) = proxy_basic_auth_header(p.userinfo.as_ref()) {
            req.push_str(&auth);
        }
        for (k, v) in headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.flush())
            .map_err(|e| HttpError::Other(format!("HTTP proxy write: {e}")))?;
        return read_http_response(&mut tcp, max_bytes).map_err(HttpError::Other);
    }

    let stream = match proxy {
        None => connect_tcp_any(&url.host, url.port, timeout).map_err(HttpError::Other)?,
        Some(ref p) if p.kind == ProxyKind::Http => {
            open_http_connect_tunnel(p, &url.host, url.port, timeout).map_err(HttpError::Other)?
        }
        Some(ref p) => {
            open_socks5_tunnel(p, &url.host, url.port, timeout).map_err(HttpError::Other)?
        }
    };

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        url.path_and_query
    );
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    if url.https {
        let tls_cfg = build_tls_client_config().map_err(|e| HttpError::Other(e.to_string()))?;
        let server_name = ServerName::try_from(url.host.clone())
            .map_err(|_| HttpError::Other(format!("invalid TLS server name: {}", url.host)))?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| HttpError::Other(format!("TLS init: {e}")))?;
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(req.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|e| HttpError::Other(format!("TLS write: {e}")))?;
        read_http_response(&mut tls, max_bytes).map_err(HttpError::Other)
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.flush())
            .map_err(|e| HttpError::Other(format!("HTTP write: {e}")))?;
        read_http_response(&mut tcp, max_bytes).map_err(HttpError::Other)
    }
}

fn read_http_response<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let mut br = BufReader::new(reader);
    let mut status_line = String::new();
    br.read_line(&mut status_line)
        .map_err(|e| format!("read HTTP status line: {e}"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;

    let mut location: Option<String> = None;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    loop {
        let mut line = String::new();
        let n = br
            .read_line(&mut line)
            .map_err(|e| format!("read HTTP header: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("location") {
                location = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            }
        }
    }

    // For 3xx redirects, the body is irrelevant; avoid waiting on slow HTML bodies.
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok((status, location, Vec::new()));
    }

    let mut body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            br.read_line(&mut size_line)
                .map_err(|e| format!("read chunk size: {e}"))?;
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_part, 16)
                .map_err(|e| format!("invalid chunk size {hex_part:?}: {e}"))?;
            if chunk_len == 0 {
                break;
            }
            if body.len().saturating_add(chunk_len) > max_bytes {
                return Err(format!("response exceeded max {max_bytes} bytes"));
            }
            let start = body.len();
            body.resize(start + chunk_len, 0);
            br.read_exact(&mut body[start..])
                .map_err(|e| format!("read chunk body: {e}"))?;
            let mut crlf = [0u8; 2];
            let _ = br.read_exact(&mut crlf);
        }
    } else if let Some(len) = content_length {
        if len > max_bytes {
            return Err(format!(
                "response {len} bytes exceeds max {max_bytes} bytes"
            ));
        }
        body.resize(len, 0);
        br.read_exact(&mut body)
            .map_err(|e| format!("read HTTP body: {e}"))?;
    } else {
        let mut limited = br.take((max_bytes + 1) as u64);
        limited
            .read_to_end(&mut body)
            .map_err(|e| format!("read HTTP body: {e}"))?;
        if body.len() > max_bytes {
            return Err(format!("response exceeded max {max_bytes} bytes"));
        }
    }

    Ok((status, location, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn semver_comparison_and_tag_normalization() {
        assert!(is_newer_version("2.0.0", "2.1.0"));
        assert!(is_newer_version("2.0.0", "v2.1.0"));
        assert!(is_newer_version("2.2.0", "2.10.0"));
        assert!(!is_newer_version("2.1.0", "2.1.0"));
        assert!(!is_newer_version("2.1.0", "v2.0.9"));
        assert_eq!(normalize_release_tag("2.3.0").unwrap(), "v2.3.0");
        assert_eq!(normalize_release_tag("v2.3.1").unwrap(), "v2.3.1");
        assert!(normalize_release_tag("../v2.3.0").is_err());
        assert!(normalize_release_tag("not-a-ver").is_err());
    }

    #[test]
    fn sha256_file_parser_validates_hex_length() {
        let valid =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  berth.tar.xz\n";
        assert_eq!(
            parse_sha256_file(valid).unwrap(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert!(parse_sha256_file("not-a-hash").is_err());
    }

    #[test]
    fn auto_update_env_precedence_and_ags_disable_flag() {
        let cfg = AutoUpdateConfig {
            mode: AutoUpdateMode::Auto,
            interval_hours: 12,
        };
        let empty = |_: &str| None;
        assert_eq!(
            resolve_effective_auto_update_with(&cfg, empty),
            (AutoUpdateMode::Auto, "config", 12)
        );

        let ags_off = |k: &str| (k == "AGS_UPDATE_CHECK").then(|| "0".to_string());
        assert_eq!(
            resolve_effective_auto_update_with(&cfg, ags_off),
            (AutoUpdateMode::Off, "env", 12)
        );

        let notify_env = |k: &str| match k {
            "BERTH_AUTO_UPDATE" => Some("notify".to_string()),
            "BERTH_UPDATE_INTERVAL_HOURS" => Some("24".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_effective_auto_update_with(&cfg, notify_env),
            (AutoUpdateMode::Notify, "env", 24)
        );

        let ci_wins = |k: &str| match k {
            "CI" => Some("true".to_string()),
            "BERTH_AUTO_UPDATE" => Some("auto".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_effective_auto_update_with(&cfg, ci_wins),
            (AutoUpdateMode::Off, "env", 12)
        );
    }

    #[test]
    fn url_proxy_and_no_proxy_parsing() {
        let ipv6 = parse_http_url("http://[::1]:8080/releases/latest").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 8080);
        assert_eq!(ipv6.path_and_query, "/releases/latest");

        assert!(host_matches_no_proxy("127.0.0.1", "localhost,127.0.0.1"));
        assert!(host_matches_no_proxy("api.github.com", ".github.com"));
        assert!(host_matches_no_proxy("github.com", "github.com:443"));
        assert!(!host_matches_no_proxy(
            "objects.githubusercontent.com",
            ".github.com"
        ));

        let target = parse_http_url("https://api.github.com/repos/a/b/releases/latest").unwrap();
        let socks = resolve_proxy_with(&target, |k| {
            (k == "HTTPS_PROXY").then(|| "socks5h://user:pass@127.0.0.1:7890".to_string())
        })
        .unwrap()
        .unwrap();
        assert_eq!(socks.kind, ProxyKind::Socks5);
        assert_eq!(socks.host, "127.0.0.1");
        assert_eq!(socks.port, 7890);
        assert_eq!(socks.userinfo, Some(("user".into(), "pass".into())));

        let bypassed = resolve_proxy_with(&target, |k| match k {
            "HTTPS_PROXY" => Some("http://127.0.0.1:7890".into()),
            "NO_PROXY" => Some(".github.com".into()),
            _ => None,
        })
        .unwrap();
        assert!(bypassed.is_none());
    }

    #[test]
    fn fetch_release_falls_back_to_web_redirect_on_api_rate_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let resp = if path.starts_with("/repos/") {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrate limit"
                        .to_string()
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/jk-zhang-meta/berth-cli/releases/tag/v2.4.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                };
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let assets = fetch_release(
            &base,
            &base,
            DEFAULT_UPDATE_REPO,
            "x86_64-unknown-linux-musl",
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(assets.version, "2.4.0");
        assert_eq!(
            assets.archive_url,
            format!(
                "{base}/{DEFAULT_UPDATE_REPO}/releases/download/v2.4.0/berth-x86_64-unknown-linux-musl.tar.xz"
            )
        );
        handle.join().unwrap();
    }

    #[test]
    fn http_and_socks5_proxies_forward_requests_end_to_end() {
        // 1. Origin mock HTTP server
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let origin_handle = thread::spawn(move || {
            let (mut s, _) = origin.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nvia-socks5!!",
            )
            .unwrap();
        });

        // 2. Minimal RFC 1928 SOCKS5 proxy forwarding to origin
        let socks = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        let socks_handle = thread::spawn(move || {
            let (mut client, _) = socks.accept().unwrap();
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            client.write_all(&[0x05, 0x00]).unwrap();

            let mut hdr = [0u8; 5];
            client.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0..4], [0x05, 0x01, 0x00, 0x03]);
            let mut domain = vec![0u8; usize::from(hdr[4])];
            client.read_exact(&mut domain).unwrap();
            let mut port_bytes = [0u8; 2];
            client.read_exact(&mut port_bytes).unwrap();
            let dst_port = u16::from_be_bytes(port_bytes);
            let dst_host = String::from_utf8(domain).unwrap();

            let mut upstream = TcpStream::connect((dst_host.as_str(), dst_port)).unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .unwrap();

            let mut c2 = client.try_clone().unwrap();
            let mut u2 = upstream.try_clone().unwrap();
            let t = thread::spawn(move || {
                let _ = std::io::copy(&mut c2, &mut u2);
                let _ = u2.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut upstream, &mut client);
            let _ = client.shutdown(std::net::Shutdown::Write);
            let _ = t.join();
        });

        let proxy_url = format!("socks5h://127.0.0.1:{socks_port}");
        let body = http_get_bytes_with_env(
            &format!("http://127.0.0.1:{origin_port}/hello"),
            &[],
            Duration::from_secs(5),
            1024,
            |k| (k == "HTTP_PROXY").then(|| proxy_url.clone()),
        )
        .unwrap();
        assert_eq!(body, b"via-socks5!!");
        socks_handle.join().unwrap();
        origin_handle.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn download_verify_and_install_verifies_sha256_version_and_swaps_atomically() {
        // Build a tiny real .tar.xz archive containing a runnable `berth` script.
        let src_dir = tempfile::tempdir().unwrap();
        let script_path = src_dir.path().join("berth");
        fs::write(&script_path, "#!/bin/sh\necho 'berth 2.1.0'\n").unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

        let archive_path = src_dir.path().join("berth.tar.xz");
        let status = Command::new("tar")
            .args(["-cJf"])
            .arg(&archive_path)
            .arg("-C")
            .arg(src_dir.path())
            .arg("berth")
            .status()
            .unwrap();
        assert!(status.success());
        let archive_bytes = fs::read(&archive_path).unwrap();
        let good_sha = format!("{:x}", Sha256::digest(&archive_bytes));
        let bad_sha = "a".repeat(64);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let archive_clone = archive_bytes.clone();
        let good_sha_clone = good_sha.clone();
        let bad_sha_clone = bad_sha.clone();

        let handle = thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let body: Vec<u8> = match path {
                    "/good.sha256" => format!("{good_sha_clone}  berth.tar.xz\n").into_bytes(),
                    "/bad.sha256" => format!("{bad_sha_clone}  berth.tar.xz\n").into_bytes(),
                    "/berth.tar.xz" => archive_clone.clone(),
                    _ => b"not found".to_vec(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });

        let target_dir = tempfile::tempdir().unwrap();
        let exe_path = target_dir.path().join("berth");
        fs::write(&exe_path, "#!/bin/sh\necho 'berth 2.0.0'\n").unwrap();
        fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Bad SHA-256 must fail closed and leave original executable untouched!
        let bad_assets = ReleaseAssets {
            version: "2.1.0".to_string(),
            target: "x86_64-unknown-linux-musl".to_string(),
            archive_url: format!("http://127.0.0.1:{port}/berth.tar.xz"),
            sha256_url: format!("http://127.0.0.1:{port}/bad.sha256"),
            sigstore_url: None,
        };
        assert!(
            download_verify_and_install(
                &bad_assets,
                DEFAULT_UPDATE_REPO,
                &exe_path,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(fs::read_to_string(&exe_path).unwrap().contains("2.0.0"));

        // 2. Candidate binary reporting wrong version must fail smoke-check!
        let wrong_ver_assets = ReleaseAssets {
            version: "9.9.9".to_string(),
            target: "x86_64-unknown-linux-musl".to_string(),
            archive_url: format!("http://127.0.0.1:{port}/berth.tar.xz"),
            sha256_url: format!("http://127.0.0.1:{port}/good.sha256"),
            sigstore_url: None,
        };
        assert!(
            download_verify_and_install(
                &wrong_ver_assets,
                DEFAULT_UPDATE_REPO,
                &exe_path,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(fs::read_to_string(&exe_path).unwrap().contains("2.0.0"));

        // 3. Good SHA-256 + matching --version must extract, smoke-check, and swap atomically!
        let good_assets = ReleaseAssets {
            version: "2.1.0".to_string(),
            target: "x86_64-unknown-linux-musl".to_string(),
            archive_url: format!("http://127.0.0.1:{port}/berth.tar.xz"),
            sha256_url: format!("http://127.0.0.1:{port}/good.sha256"),
            sigstore_url: None,
        };
        let installed_sha = download_verify_and_install(
            &good_assets,
            DEFAULT_UPDATE_REPO,
            &exe_path,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(installed_sha, good_sha);
        assert!(fs::read_to_string(&exe_path).unwrap().contains("2.1.0"));

        handle.join().unwrap();
    }

    #[test]
    fn nonblocking_file_lock_serializes_concurrent_updaters() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("update.lock");
        let first = acquire_lock_nonblocking(&lock_path).unwrap();
        assert!(first.is_some());
        let second = acquire_lock_nonblocking(&lock_path).unwrap();
        assert!(
            second.is_none(),
            "second concurrent updater must skip cleanly"
        );
        drop(first);
        let third = acquire_lock_nonblocking(&lock_path).unwrap();
        assert!(third.is_some(), "lock must release after drop");
    }

    #[test]
    fn redirect_validation_refuses_https_downgrade_and_preserves_relative() {
        let https = parse_http_url("https://api.github.com/repos/a/b/releases/latest").unwrap();
        let err = resolve_redirect_url(
            &https,
            "https://api.github.com/repos/a/b/releases/latest",
            "http://evil.example/berth.tar.xz",
        )
        .unwrap_err();
        assert!(err.contains("downgrade"), "unexpected error: {err}");

        let (rel_url, rel_parsed) = resolve_redirect_url(
            &https,
            "https://api.github.com/repos/a/b/releases/latest",
            "/releases/tag/v2.3.1",
        )
        .unwrap();
        assert_eq!(rel_url, "https://api.github.com/releases/tag/v2.3.1");
        assert!(rel_parsed.https);
    }

    #[test]
    fn http_connect_tunnel_sends_basic_auth_and_bridges_bytes() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = proxy.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("CONNECT api.github.com:443 HTTP/1.1\r\n"));
            let expected_auth = base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t");
            assert!(
                req.contains(&format!("Proxy-Authorization: Basic {expected_auth}\r\n")),
                "missing basic auth in CONNECT request: {req}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\ntunnel-ok")
                .unwrap();
        });

        let cfg = ProxyConfig {
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: proxy_port,
            userinfo: Some(("alice".into(), "s3cr3t".into())),
        };
        let mut tun =
            open_http_connect_tunnel(&cfg, "api.github.com", 443, Duration::from_secs(5)).unwrap();
        let mut payload = [0u8; 9];
        tun.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"tunnel-ok");
        handle.join().unwrap();
    }
}
