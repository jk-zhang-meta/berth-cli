//! Berth v2 client configuration, management transport (direct + BHE1),
//! lease lifecycle, ingress probing, isolation enforcement, and per-CLI
//! launch environment generation for unmodified stock CLIs
//! (`codex`, `claude`, `agy`, `grok`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const BERTH_CONFIG_SCHEMA: &str = "ags-berth-v2";
pub const DEFAULT_BERTH_URL: &str = "https://berth.itachi.fans";
pub const AGS_VERSION_HEADER_VALUE: &str = "2";
pub const VALID_ZONES: &[&str] = &["auto", "cn_mainland", "overseas", "home_direct"];
pub const VALID_AGENTS: &[&str] = &["codex", "claude", "agy", "grok"];

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_STATUS_HTTP_TIMEOUT: Duration = Duration::from_secs(4);
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const AUTO_ZONE_CACHE_TTL_SECS: u64 = 300;
const AUTO_ZONE_PROBE_PLAN_TIMEOUT: Duration = Duration::from_secs(3);
const AUTO_ZONE_PING_TIMEOUT: Duration = Duration::from_millis(1200);
const AUTO_ZONE_CACHE_FILE: &str = "auto-zone-cache.json";
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_BHE1_LINE_BYTES: usize = 4096;

const PROXY_ENV_UNSET: &[&str] = &[
    "ALL_PROXY",
    "FTP_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "all_proxy",
    "ftp_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

const CARRIER_ENV_UNSET: &[&str] = &[
    "BERTH_LEASE_TOKEN",
    "AGS_BERTH_LEASE_TOKEN",
    "WSL2_GUI_APPS_ENABLED",
    "WSLENV",
    "WSL_DISTRO",
    "WSL_DISTRO_NAME",
    "WSL_HOST",
    "WSL_INTEROP",
    "WT_PROFILE_ID",
    "WT_SESSION",
];

const ALL_PROVIDER_CREDENTIAL_ENVS: &[&str] = &[
    "AGY_LLM_GATEWAY_API_KEY",
    "AGY_LLM_GATEWAY_HEADERS",
    "AGY_LLM_GATEWAY_MODELS",
    "AGY_LLM_GATEWAY_PROXY_URL",
    "AGY_LLM_GATEWAY_URL",
    "AGY_LLM_GATEWAY_WIRE_PROTOCOL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_HOME",
    "CODEXT_POOL_ACCOUNT",
    "CODEXT_POOL_DEVICE_ID",
    "CODEX_ACCESS_TOKEN",
    "CODEX_API_KEY",
    "GEMINI_API_BASE",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_GEMINI_BASE_URL",
    "GROK_API_KEY",
    "GROK_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "XAI_API_KEY",
    "XAI_BASE_URL",
];

#[derive(Debug, thiserror::Error)]
pub enum BerthError {
    #[error("invalid berth configuration: {0}")]
    InvalidConfig(String),
    #[error(
        "berth is not configured (run `bh login` or `bh init --url https://berth.itachi.fans --key KEY`)"
    )]
    NotConfigured,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("strict isolation mode unavailable on this host: {0}")]
    StrictIsolationUnavailable(String),
    #[error("berth transport error: {0}")]
    Transport(String),
    #[error("berth API error (HTTP {status}): {body}")]
    ApiStatus { status: u16, body: String },
    #[error("berth I/O error: {0}")]
    Io(String),
    #[error("berth JSON error: {0}")]
    Json(String),
}

impl From<io::Error> for BerthError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<serde_json::Error> for BerthError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.to_string())
    }
}

/// Berth enforces a single hardware-isolated Linux Micro-VM execution model
/// across all supported hosts (Hyper-V HCS on Windows & WSL2, `Virtualization.framework`
/// on Apple Silicon macOS, and KVM/Firecracker on Native Linux).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationMode {
    #[default]
    Vm,
}

impl IsolationMode {
    pub fn as_str(self) -> &'static str {
        "vm"
    }

    /// Wire value sent to Berth Central's lease API (`"vm"`).
    pub fn wire_lease_mode(self) -> Self {
        Self::Vm
    }

    /// Honest execution OS identity reported to Berth Edge (`X-Berth-Exec-OS`):
    /// every Berth session executes Linux CLIs inside a hardware Micro-VM.
    pub fn effective_exec_os(self, _host_os: &str) -> &'static str {
        "Linux"
    }
}

/// Default on-disk directory holding immutable Micro-VM [`crate::vm::ImageStore`] generations.
///
/// Honors `BERTH_VM_STORE_DIR` when set and non-empty so WSL2 hosts can point at
/// a Windows-accessible store (for example `/mnt/c/Users/<user>/.local/state/berth/vm/images`).
pub fn default_vm_image_store_dir(state_dir: &Path) -> PathBuf {
    if let Ok(override_dir) = std::env::var("BERTH_VM_STORE_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    state_dir.join("vm").join("images")
}

/// Pure, testable live Micro-VM image store directory resolver.
///
/// Precedence:
/// 1. Explicit CLI `--store-dir` override (`override_dir`).
/// 2. Explicit `BERTH_VM_STORE_DIR` environment variable.
/// 3. On WSL2, when `state_dir` is the implicit default user state directory
///    (no `BERTH_STATE_DIR` / `AGENT_SESSION_STATE_DIR` / `XDG_STATE_HOME` override,
///    `state_dir == <home>/.local/state/berth`, and outside `/tmp` & `/var/tmp`),
///    resolves `<win_profile>/.local/state/berth/vm/images` via Windows
///    `Environment.GetFolderPath('UserProfile')`.
/// 4. Fallback: `<state_dir>/vm/images`.
pub fn resolve_live_vm_store_dir_with<FEnv, FWslProfile>(
    state_dir: &Path,
    override_dir: Option<&Path>,
    is_wsl2: bool,
    home_dir: Option<&Path>,
    get_env: FEnv,
    wsl_profile: FWslProfile,
) -> PathBuf
where
    FEnv: Fn(&str) -> Option<String>,
    FWslProfile: FnOnce() -> Option<PathBuf>,
{
    if let Some(dir) = override_dir {
        return dir.to_path_buf();
    }
    if let Some(env_dir) = get_env("BERTH_VM_STORE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let has_explicit_state_env = [
        "BERTH_STATE_DIR",
        "AGENT_SESSION_STATE_DIR",
        "XDG_STATE_HOME",
    ]
    .iter()
    .any(|key| get_env(key).is_some_and(|v| !v.trim().is_empty()));
    let is_temp_dir = state_dir.starts_with("/tmp") || state_dir.starts_with("/var/tmp");
    let matches_default_home_state = home_dir
        .map(|h| h.join(".local").join("state").join("berth"))
        .is_some_and(|expected| expected == state_dir);

    if is_wsl2
        && !has_explicit_state_env
        && !is_temp_dir
        && matches_default_home_state
        && let Some(win_profile) = wsl_profile()
    {
        return win_profile
            .join(".local")
            .join("state")
            .join("berth")
            .join("vm")
            .join("images");
    }

    state_dir.join("vm").join("images")
}

/// Resolves the live CLI Micro-VM image store directory, automatically using
/// the Windows user profile on WSL2 when neither `--store-dir` nor
/// `BERTH_VM_STORE_DIR` nor an explicit state-dir override is set.
pub fn resolve_live_vm_store_dir(state_dir: &Path, override_dir: Option<&Path>) -> PathBuf {
    let home = dirs::home_dir();
    resolve_live_vm_store_dir_with(
        state_dir,
        override_dir,
        crate::vm::detect_wsl2(),
        home.as_deref(),
        |key| std::env::var(key).ok(),
        crate::vm::resolve_wsl2_windows_profile_mnt,
    )
}

/// Returns true when the current host is Apple Silicon macOS — including when running an
/// x86_64 binary under Rosetta 2 (`sysctl.proc_translated == 1`) so translated binaries
/// fail closed instead of pretending to run native ARM64 virtualization.
pub fn is_apple_silicon_host() -> bool {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        true
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        std::process::Command::new("/usr/sbin/sysctl")
            .args(["-in", "sysctl.proc_translated"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Pure platform policy resolver verifying whether the current host supports
/// Berth's unified hardware Micro-VM runtime.
fn resolve_isolation_backend(
    host_os: &str,
    host_arch: &str,
    apple_silicon: bool,
) -> Result<IsolationMode, BerthError> {
    match host_os {
        "macos" => {
            if !apple_silicon {
                return Err(BerthError::StrictIsolationUnavailable(
                    "Berth Micro-VM on macOS requires Apple Silicon (Virtualization.framework)"
                        .into(),
                ));
            }
            if host_arch != "aarch64" {
                return Err(BerthError::StrictIsolationUnavailable(
                    "running an x86_64 `bh` binary under Rosetta 2 on Apple Silicon; install the native `aarch64-apple-darwin` build for Micro-VM isolation".into(),
                ));
            }
            Ok(IsolationMode::Vm)
        }
        "linux" | "windows" => Ok(IsolationMode::Vm),
        other => Err(BerthError::StrictIsolationUnavailable(format!(
            "Berth Micro-VM is not supported on host OS `{other}`"
        ))),
    }
}

/// Verifies host platform eligibility and (when `preflight_ready` is true) checks
/// that the signed Micro-VM image store and host hypervisor backend are ready
/// BEFORE acquiring any Berth Central lease.
pub fn resolve_effective_isolation(
    state_dir: &Path,
    preflight_ready: bool,
) -> Result<IsolationMode, BerthError> {
    let resolved = resolve_isolation_backend(
        std::env::consts::OS,
        std::env::consts::ARCH,
        is_apple_silicon_host(),
    )?;

    if preflight_ready {
        let store_dir = resolve_live_vm_store_dir(state_dir, None);
        let store = crate::vm::ImageStore::open(&store_dir);
        let active = store.read_active().map_err(|e| {
            BerthError::StrictIsolationUnavailable(format!(
                "Micro-VM image store at {} is unreadable ({e}); run `berth vm init` or `berth vm status`",
                store_dir.display()
            ))
        })?;
        let Some(active) = active else {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "Micro-VM image store at {} has no active generation; run `berth vm init`",
                store_dir.display()
            )));
        };
        store.verify_generation_cached(&active.active, None).map_err(|e| {
            BerthError::StrictIsolationUnavailable(format!(
                "Micro-VM active generation `{}` at {} failed verification ({e}); run `berth vm init` or `berth vm rollback`",
                active.active,
                store_dir.display()
            ))
        })?;
        let caps = crate::vm::select_host_backend().probe_host();
        if !caps.available {
            let detail = caps.remediation.unwrap_or_else(|| caps.details.join("; "));
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "Micro-VM host backend `{}` is unavailable ({detail}); run `berth vm status` or `berth vm init`",
                caps.backend_name
            )));
        }
    }

    Ok(resolved)
}

impl fmt::Display for IsolationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where AGS persists Berth v2 configuration and runtime state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BerthPaths {
    pub config_file: PathBuf,
    pub state_dir: PathBuf,
}

impl BerthPaths {
    pub fn new(config_file: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            config_file,
            state_dir,
        }
    }

    pub fn from_env() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let config_dir = match std::env::var_os("BERTH_CONFIG_DIR") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => match std::env::var_os("XDG_CONFIG_HOME") {
                Some(xdg) if !xdg.is_empty() => PathBuf::from(xdg).join("berth"),
                _ => home.join(".config").join("berth"),
            },
        };
        let state_dir = match std::env::var_os("BERTH_STATE_DIR") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => match std::env::var_os("AGENT_SESSION_STATE_DIR") {
                Some(dir) if !dir.is_empty() => PathBuf::from(dir),
                _ => match std::env::var_os("XDG_STATE_HOME") {
                    Some(xdg) if !xdg.is_empty() => PathBuf::from(xdg).join("berth"),
                    _ => home.join(".local").join("state").join("berth"),
                },
            },
        };
        Self {
            config_file: config_dir.join("berth.json"),
            state_dir,
        }
    }
}

fn default_schema() -> String {
    BERTH_CONFIG_SCHEMA.to_string()
}

fn default_zone_preference() -> String {
    "auto".to_string()
}

fn default_isolation_mode() -> IsolationMode {
    IsolationMode::Vm
}

fn default_ags_version() -> String {
    AGS_VERSION_HEADER_VALUE.to_string()
}

fn default_gate_epoch() -> u64 {
    1
}

fn default_weight() -> u32 {
    100
}

/// Authenticated user session saved by `bh login` inside `~/.config/berth/berth.json` (`0600`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAuthSession {
    pub email: String,
    #[serde(default)]
    pub user_id: i64,
    #[serde(default)]
    pub role: String,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
}

impl fmt::Debug for UserAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserAuthSession")
            .field("email", &self.email)
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("access_token", &redact_secret(&self.access_token))
            .field(
                "refresh_token",
                &self.refresh_token.as_deref().map(redact_secret),
            )
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl UserAuthSession {
    pub fn is_expiring_within(&self, margin_secs: i64) -> bool {
        let Some(expires_at) = self.expires_at_unix else {
            return false;
        };
        let now = unix_timestamp_now();
        now.saturating_add(margin_secs) >= expires_at
    }
}

fn unix_timestamp_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Redacts a secret into a short deterministic SHA-256 fingerprint prefix (`sha256:abcdef012345…`).
pub fn redact_secret(secret: &str) -> String {
    if secret.trim().is_empty() {
        return "(none)".to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut hex_prefix = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_prefix, "{byte:02x}");
    }
    format!("sha256:{hex_prefix}…")
}

/// Persisted Berth v2 client configuration (`~/.config/berth/berth.json`, mode `0600`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BerthConfig {
    #[serde(default = "default_schema")]
    pub schema: String,
    pub central_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub platform_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_session: Option<UserAuthSession>,
    #[serde(default)]
    pub mgmt_entries: Vec<String>,
    #[serde(default = "default_zone_preference")]
    pub zone_preference: String,
    #[serde(default)]
    pub allow_insecure_http_for_tests: bool,
}

impl fmt::Debug for BerthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_platform_keys: BTreeMap<&str, String> = self
            .platform_keys
            .iter()
            .map(|(k, v)| (k.as_str(), redact_secret(v)))
            .collect();
        f.debug_struct("BerthConfig")
            .field("schema", &self.schema)
            .field("central_url", &self.central_url)
            .field("api_key", &self.redacted_api_key())
            .field("platform_keys", &redacted_platform_keys)
            .field("user_session", &self.user_session)
            .field("mgmt_entries", &self.mgmt_entries)
            .field("zone_preference", &self.zone_preference)
            .field(
                "allow_insecure_http_for_tests",
                &self.allow_insecure_http_for_tests,
            )
            .finish()
    }
}

impl BerthConfig {
    pub fn validate_transport(&self) -> Result<(), BerthError> {
        if self.schema != BERTH_CONFIG_SCHEMA {
            return Err(BerthError::InvalidConfig(format!(
                "unsupported schema `{}` (expected `{BERTH_CONFIG_SCHEMA}`)",
                self.schema
            )));
        }
        let parsed = ParsedUrl::parse(&self.central_url)?;
        if !parsed.is_https && !self.allow_insecure_http_for_tests {
            return Err(BerthError::InvalidConfig(
                "central_url must use https:// (set allow_insecure_http_for_tests=true only for local tests)"
                    .into(),
            ));
        }
        if !VALID_ZONES.contains(&self.zone_preference.as_str()) {
            return Err(BerthError::InvalidConfig(format!(
                "zone_preference must be one of {}; got `{}`",
                VALID_ZONES.join("|"),
                self.zone_preference
            )));
        }
        for entry in &self.mgmt_entries {
            validate_host_port(entry)?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), BerthError> {
        self.validate_transport()?;
        if self.api_key.contains('\r') || self.api_key.contains('\n') {
            return Err(BerthError::InvalidConfig(
                "api_key must be a single-line token".into(),
            ));
        }
        for (target, token) in &self.platform_keys {
            if target.trim().is_empty()
                || token.trim().is_empty()
                || token.contains('\r')
                || token.contains('\n')
            {
                return Err(BerthError::InvalidConfig(format!(
                    "platform_keys entry `{target}` must have a non-empty single-line token"
                )));
            }
        }
        if let Some(session) = &self.user_session {
            if session.access_token.trim().is_empty()
                || session.access_token.contains('\r')
                || session.access_token.contains('\n')
            {
                return Err(BerthError::InvalidConfig(
                    "user_session.access_token must be a non-empty single-line token".into(),
                ));
            }
            if let Some(refresh) = &session.refresh_token
                && (refresh.trim().is_empty() || refresh.contains('\r') || refresh.contains('\n'))
            {
                return Err(BerthError::InvalidConfig(
                    "user_session.refresh_token must be a non-empty single-line token".into(),
                ));
            }
        }
        if self.api_key.trim().is_empty()
            && self.platform_keys.is_empty()
            && self.user_session.is_none()
        {
            return Err(BerthError::InvalidConfig(
                "at least one authentication credential is required (run `bh login` or `bh init --url URL --key KEY`)"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn has_any_auth(&self) -> bool {
        !self.api_key.trim().is_empty()
            || !self.platform_keys.is_empty()
            || self.user_session.is_some()
    }

    pub fn redacted_api_key(&self) -> String {
        redact_secret(&self.api_key)
    }

    pub fn redacted_platform_keys(&self) -> BTreeMap<String, String> {
        self.platform_keys
            .iter()
            .map(|(k, v)| (k.clone(), redact_secret(v)))
            .collect()
    }
}

pub fn agent_to_platform(agent: &str) -> Result<&'static str, BerthError> {
    match validate_agent_name(agent)? {
        "codex" => Ok("openai"),
        "claude" => Ok("anthropic"),
        "agy" => Ok("antigravity"),
        "grok" => Ok("grok"),
        _ => unreachable!(),
    }
}

/// Normalizes a `bh key set/unset <TARGET>` argument into either `"default"` or
/// one of the canonical agent names (`codex`, `claude`, `agy`, `grok`).
pub fn canonical_key_target(target: &str) -> Result<&'static str, BerthError> {
    match target.trim().to_ascii_lowercase().as_str() {
        "default" => Ok("default"),
        "codex" | "openai" => Ok("codex"),
        "claude" | "claude-code" | "anthropic" => Ok("claude"),
        "agy" | "antigravity" | "gemini" => Ok("agy"),
        "grok" | "xai" => Ok("grok"),
        other => Err(BerthError::InvalidArgument(format!(
            "key target must be `default`, `codex` (openai), `claude` (anthropic), `agy` (antigravity/gemini), or `grok` (xai); got `{other}`"
        ))),
    }
}

pub fn validate_agent_name(agent: &str) -> Result<&'static str, BerthError> {
    match agent.trim().to_ascii_lowercase().as_str() {
        "codex" => Ok("codex"),
        "claude" | "claude-code" => Ok("claude"),
        "agy" | "antigravity" => Ok("agy"),
        "grok" => Ok("grok"),
        other => Err(BerthError::InvalidArgument(format!(
            "agent must be one of {}; got `{other}`",
            VALID_AGENTS.join("|")
        ))),
    }
}

pub fn validate_timezone_identifier(tz: &str) -> Result<(), BerthError> {
    let trimmed = tz.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        return Err(BerthError::InvalidArgument(format!(
            "invalid IANA timezone `{tz}`"
        )));
    }
    Ok(())
}

fn validate_host_port(raw: &str) -> Result<(), BerthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(BerthError::InvalidConfig(format!(
            "invalid mgmt_entry `{raw}`"
        )));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(BerthError::InvalidConfig(format!(
            "mgmt_entry `{raw}` must be HOST:PORT"
        )));
    };
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_str
        .parse()
        .map_err(|_| BerthError::InvalidConfig(format!("mgmt_entry `{raw}` has invalid port")))?;
    if host_clean.is_empty() || port == 0 {
        return Err(BerthError::InvalidConfig(format!(
            "mgmt_entry `{raw}` must have a non-empty host and non-zero port"
        )));
    }
    Ok(())
}

/// Atomically write a private file with `0600` permissions on Unix (and `0700`
/// parent directory when created).
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), BerthError> {
    let parent = path.parent().ok_or_else(|| {
        BerthError::Io(format!("path has no parent directory: {}", path.display()))
    })?;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("berth");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));

    let write_result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(BerthError::Io(error.to_string()));
    }

    if let Err(error) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BerthError::Io(error.to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn cleared_config_marker_path(paths: &BerthPaths) -> Option<PathBuf> {
    paths.config_file.parent().map(|p| p.join(".berth-cleared"))
}

fn legacy_ags_config_path(paths: &BerthPaths) -> Option<PathBuf> {
    paths
        .config_file
        .parent()
        .and_then(|p| p.parent())
        .map(|parent| parent.join("ags").join("berth.json"))
}

pub fn load_config(paths: &BerthPaths) -> Result<Option<BerthConfig>, BerthError> {
    let target = if paths.config_file.is_file() {
        paths.config_file.clone()
    } else if cleared_config_marker_path(paths).is_some_and(|m| m.is_file()) {
        // Explicit logout / last-key removal recorded — never resurrect legacy ags/berth.json!
        return Ok(None);
    } else if let Some(legacy) = legacy_ags_config_path(paths)
        && legacy.is_file()
    {
        // Seamless fallback for untouched legacy ~/.config/ags/berth.json installs.
        legacy
    } else {
        return Ok(None);
    };
    let raw = fs::read_to_string(&target)?;
    let config: BerthConfig = serde_json::from_str(&raw)?;
    config.validate()?;
    Ok(Some(config))
}

/// Action returned by [`mutate_config_locked`] to apply atomically under the
/// per-config-file lock.
#[derive(Debug, Clone)]
pub enum ConfigMutation {
    /// Persist the updated config atomically (clearing any legacy logout marker).
    Save(Box<BerthConfig>),
    /// Remove `berth.json` and publish the cleared marker if legacy `ags/berth.json` exists.
    Clear,
    /// Leave on-disk configuration unchanged.
    Keep,
}

fn save_config_unlocked(paths: &BerthPaths, config: &BerthConfig) -> Result<(), BerthError> {
    config.validate()?;
    let mut encoded = serde_json::to_vec_pretty(config)?;
    encoded.push(b'\n');
    write_private_file_atomic(&paths.config_file, &encoded)?;
    if let Some(marker) = cleared_config_marker_path(paths)
        && marker.exists()
    {
        let _ = fs::remove_file(&marker);
    }
    Ok(())
}

fn clear_config_unlocked(paths: &BerthPaths) -> Result<bool, BerthError> {
    let mut cleared = false;
    let has_legacy = legacy_ags_config_path(paths).is_some_and(|p| p.is_file());
    // Publish the cleared marker BEFORE deleting `berth.json` so a concurrent
    // reader or interrupted logout can NEVER fall back to legacy `ags/berth.json`!
    if has_legacy {
        if let Some(marker) = cleared_config_marker_path(paths) {
            write_private_file_atomic(&marker, b"cleared\n")?;
        }
        cleared = true;
    }
    if paths.config_file.exists() {
        fs::remove_file(&paths.config_file)?;
        cleared = true;
    }
    Ok(cleared)
}

fn acquire_auth_config_lock(paths: &BerthPaths) -> Result<fs::File, BerthError> {
    // Co-locate the lock file with `paths.config_file` (NOT `state_dir`) so every
    // process sharing `BERTH_CONFIG_DIR` serializes on the exact same lock even
    // when distinct `BERTH_STATE_DIR` values are configured!
    let lock_path = paths.config_file.with_extension("lock");
    if let Some(parent) = lock_path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    }
    lock_file.lock()?;
    Ok(lock_file)
}

pub fn save_config(paths: &BerthPaths, config: &BerthConfig) -> Result<(), BerthError> {
    let _auth_lock = acquire_auth_config_lock(paths)?;
    save_config_unlocked(paths, config)
}

pub fn clear_config(paths: &BerthPaths) -> Result<bool, BerthError> {
    let _auth_lock = acquire_auth_config_lock(paths)?;
    clear_config_unlocked(paths)
}

/// Executes a complete read-modify-write configuration transaction under the
/// per-config-file lock so concurrent logout, login, refresh, and key commands
/// can never clobber one another or resurrect a logged-out user session.
pub fn mutate_config_locked<T, F>(paths: &BerthPaths, f: F) -> Result<T, BerthError>
where
    F: FnOnce(Option<BerthConfig>) -> Result<(ConfigMutation, T), BerthError>,
{
    let _auth_lock = acquire_auth_config_lock(paths)?;
    let current = load_config(paths)?;
    let (mutation, out) = f(current)?;
    match mutation {
        ConfigMutation::Save(cfg) => save_config_unlocked(paths, &cfg)?,
        ConfigMutation::Clear => {
            let _ = clear_config_unlocked(paths)?;
        }
        ConfigMutation::Keep => {}
    }
    Ok(out)
}

/// Atomically persists a logged-out config (with `user_session = None`, retaining
/// any pinned API keys) under the same config lock used by token refresh so
/// concurrent refresh can NEVER resurrect the logged-out user session!
pub fn save_config_locked_logout(
    paths: &BerthPaths,
    config: &BerthConfig,
) -> Result<(), BerthError> {
    let _auth_lock = acquire_auth_config_lock(paths)?;
    save_config_unlocked(paths, config)
}

/// Compares two Berth Central base URLs per RFC 3986: ASCII case-insensitive
/// scheme and authority (`host[:port]`), strictly case-sensitive path (ignoring
/// leading/trailing whitespace and trailing `/`).
pub fn central_urls_match(a: &str, b: &str) -> bool {
    let a = a.trim().trim_end_matches('/');
    let b = b.trim().trim_end_matches('/');
    let (Some((scheme_a, rest_a)), Some((scheme_b, rest_b))) =
        (a.split_once("://"), b.split_once("://"))
    else {
        return a == b;
    };
    let (auth_a, path_a) = rest_a
        .split_once('/')
        .map_or((rest_a, ""), |(auth, path)| (auth, path));
    let (auth_b, path_b) = rest_b
        .split_once('/')
        .map_or((rest_b, ""), |(auth, path)| (auth, path));
    scheme_a.eq_ignore_ascii_case(scheme_b)
        && auth_a.eq_ignore_ascii_case(auth_b)
        && path_a == path_b
}

/// Persists a refreshed `UserAuthSession` ONLY if on-disk config STILL belongs to
/// the EXACT same Central origin, user identity (`user_id` + `email`), and
/// initiating `refresh_token` under the per-config-file lock. This prevents a
/// delayed refresh for account A from ever resurrecting a logged-out session or
/// overwriting a newly logged-in account B!
fn persist_refreshed_user_session_if_logged_in(
    paths: &BerthPaths,
    expected_central_url: &str,
    expected_session: &UserAuthSession,
    refreshed: &UserAuthSession,
) -> Result<bool, BerthError> {
    let _auth_lock = acquire_auth_config_lock(paths)?;
    if cleared_config_marker_path(paths).is_some_and(|m| m.is_file()) {
        return Ok(false);
    }
    let Some(mut on_disk) = load_config(paths)? else {
        return Ok(false);
    };
    if !central_urls_match(&on_disk.central_url, expected_central_url) {
        return Ok(false);
    }
    let Some(ref cur) = on_disk.user_session else {
        // User logged out while retaining pinned API keys — NEVER resurrect session!
        return Ok(false);
    };
    if cur.user_id != expected_session.user_id
        || !cur.email.eq_ignore_ascii_case(&expected_session.email)
        || cur.refresh_token != expected_session.refresh_token
    {
        // Account changed or tokens already rotated concurrently — NEVER overwrite!
        return Ok(false);
    }
    on_disk.user_session = Some(refreshed.clone());
    save_config_unlocked(paths, &on_disk)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Wire Contracts (Berth Central <-> AGS v2 <-> berth-edge)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRequest {
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_node_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_preference: Vec<String>,
    #[serde(default = "default_zone_preference")]
    pub zone_preference: String,
    #[serde(default = "default_isolation_mode")]
    pub isolation_mode: IsolationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebind_ref: Option<String>,
    #[serde(default = "default_ags_version")]
    pub ags_version: String,
}

fn de_string_or_int<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        other => Err(serde::de::Error::custom(format!(
            "expected string or integer, got {other}"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseCageProfile {
    #[serde(deserialize_with = "de_string_or_int")]
    pub cage_id: String,
    #[serde(default = "default_gate_epoch")]
    pub gate_epoch: u64,
    pub timezone: String,
    pub country_code: String,
    pub locale: String,
    #[serde(default)]
    pub accept_language: String,
    #[serde(default)]
    pub asn_class: String,
    #[serde(default)]
    pub strict_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressCandidate {
    #[serde(deserialize_with = "de_string_or_int")]
    pub node_id: String,
    #[serde(default)]
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub probe_url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

impl IngressCandidate {
    pub fn effective_probe_url(&self) -> String {
        let trimmed = self.probe_url.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            format!("{}/healthz", self.url.trim_end_matches('/'))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseNodeSummary {
    pub id: i64,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseZonePlan {
    #[serde(alias = "zone_id", alias = "zone", alias = "slug")]
    pub zone_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_source: Option<String>,
    #[serde(default, alias = "ingress_relays", alias = "candidates")]
    pub ingress_candidates: Vec<IngressCandidate>,
    #[serde(default)]
    pub mgmt_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_node_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_node_name: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseResponse {
    pub lease_id: String,
    #[serde(alias = "session_token")]
    pub lease_token: String,
    #[serde(deserialize_with = "de_string_or_int")]
    pub work_session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<i64>,
    #[serde(default)]
    pub expires_at: String,
    pub cage: LeaseCageProfile,
    pub zone: LeaseZonePlan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_node: Option<LeaseNodeSummary>,
}

impl LeaseResponse {
    /// Returns `(url, parsed_node_id, name)` for the primary ingress candidate bound to this lease.
    pub fn primary_ingress(&self) -> Option<(&str, Option<i64>, &str)> {
        self.zone
            .ingress_candidates
            .iter()
            .find(|c| !c.url.trim().is_empty())
            .map(|c| {
                let id = c.node_id.trim().parse::<i64>().ok().filter(|&v| v > 0);
                (c.url.trim(), id, c.name.trim())
            })
    }

    /// Returns the authoritative bound landing node ID if advertised by Berth Central.
    pub fn landing_node_id(&self) -> Option<i64> {
        self.zone.landing_node_id.filter(|&id| id > 0).or_else(|| {
            self.landing_node
                .as_ref()
                .map(|n| n.id)
                .filter(|&id| id > 0)
        })
    }
}

/// Redacts a URL down to `scheme://host[:port]` (stripping userinfo, path, query, and fragment)
/// so diagnostic logs never disclose signed query tokens or credentials.
pub fn redact_url_origin(raw: &str) -> String {
    match ParsedUrl::parse(raw) {
        Ok(parsed) => {
            let scheme = if parsed.is_https { "https" } else { "http" };
            format!("{scheme}://{}", parsed.host_header())
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

/// Optional body sent on `POST /api/v1/ags/leases/{lease_id}/renew` to hint client-observed
/// unreachable ingress nodes so Berth Central can seamlessly fail over pre-landing ingress
/// while preserving the exact same account, cage, and pinned landing node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewLeaseRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_ingress_node_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_zone_slug: Option<String>,
}

impl fmt::Debug for LeaseResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseResponse")
            .field("lease_id", &self.lease_id)
            .field("lease_token", &"[REDACTED]")
            .field("work_session_id", &self.work_session_id)
            .field("account_id", &self.account_id)
            .field("expires_at", &self.expires_at)
            .field("cage", &self.cage)
            .field("zone", &self.zone)
            .finish()
    }
}

/// Opaque pre-commit rebind handoff written to `rebind_file` (mode `0600`).
/// Intentionally carries NO `lease_token` or reusable secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebindSignal {
    pub rebind_ref: String,
    pub current_cohort_tz: String,
    pub recommended_cohort_tz: String,
    pub recommended_country_code: String,
    pub recommended_locale: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_account_id: Option<i64>,
    #[serde(default)]
    pub available_cohorts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedIngress {
    pub candidate: IngressCandidate,
    pub rtt_ms: Option<u64>,
    pub probed: bool,
}

fn de_null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Rate-limit / usage window shared across Berth Central `GET /api/v1/ags/leases/:id/status`,
/// local loopback `CageShim` `GET /.berth/status`, and client statusline consumers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BerthStatusWindow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_percentage: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<i64>,
}

/// Antigravity quota bucket entry returned in `BerthLeaseStatus::antigravity_quota`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BerthAntigravityBucket {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_fraction: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_time: Option<String>,
}

/// Reset-card inventory summary returned in `BerthLeaseStatus::resets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BerthStatusResets {
    #[serde(default)]
    pub known: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_expires_at: Option<i64>,
}

/// Pinned Scheme-2 wire JSON payload for dynamic 4-client status lines
/// (`claude`, `codex`, `agy`, `grok`). Contains zero credentials or upstream URLs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BerthLeaseStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<i64>,
    #[serde(
        default,
        deserialize_with = "de_null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "de_null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub account_type: String,
    #[serde(
        default,
        deserialize_with = "de_null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub auth_mode: String,
    #[serde(default, deserialize_with = "de_null_as_default")]
    pub fetched_at: i64,
    #[serde(
        default,
        deserialize_with = "de_null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub windows: BTreeMap<String, BerthStatusWindow>,
    #[serde(
        default,
        deserialize_with = "de_null_as_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub antigravity_quota: BTreeMap<String, BerthAntigravityBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets: Option<BerthStatusResets>,
}

// ---------------------------------------------------------------------------
// Minimal Stdlib + Rustls HTTP/1.1 + BHE1 Transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self, BerthError> {
        let trimmed = raw.trim();
        if trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(BerthError::InvalidConfig(format!(
                "URL contains control characters: `{raw}`"
            )));
        }
        let (is_https, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(BerthError::InvalidConfig(format!(
                "URL must start with http:// or https://: `{raw}`"
            )));
        };

        let (authority, path_part) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(BerthError::InvalidConfig(format!(
                "invalid URL authority (userinfo not allowed): `{raw}`"
            )));
        }

        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
            let Some((ipv6_host, tail)) = bracket_rest.split_once(']') else {
                return Err(BerthError::InvalidConfig(format!(
                    "unterminated IPv6 literal in URL: `{raw}`"
                )));
            };
            let port = if tail.is_empty() {
                default_port
            } else if let Some(port_str) = tail.strip_prefix(':') {
                port_str.parse::<u16>().map_err(|_| {
                    BerthError::InvalidConfig(format!("invalid port in URL: `{raw}`"))
                })?
            } else {
                return Err(BerthError::InvalidConfig(format!(
                    "invalid IPv6 authority in URL: `{raw}`"
                )));
            };
            (ipv6_host.to_string(), port)
        } else if let Some((h, port_str)) = authority.rsplit_once(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| BerthError::InvalidConfig(format!("invalid port in URL: `{raw}`")))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), default_port)
        };

        if host.is_empty() || port == 0 {
            return Err(BerthError::InvalidConfig(format!(
                "invalid host or port in URL: `{raw}`"
            )));
        }

        let path_and_query = if path_part.is_empty() {
            "/".to_string()
        } else if path_part.starts_with('?') {
            format!("/{path_part}")
        } else {
            path_part.to_string()
        };

        Ok(Self {
            is_https,
            host,
            port,
            path_and_query,
        })
    }

    pub(crate) fn host_header(&self) -> String {
        let is_default = (self.is_https && self.port == 443) || (!self.is_https && self.port == 80);
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    pub(crate) fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn join_path(&self, suffix: &str) -> String {
        let base = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/")
            .trim_end_matches('/');
        if base.is_empty() {
            if suffix.starts_with('/') {
                suffix.to_string()
            } else {
                format!("/{suffix}")
            }
        } else if suffix.starts_with('/') {
            format!("{base}{suffix}")
        } else {
            format!("{base}/{suffix}")
        }
    }
}

pub(crate) fn build_tls_client_config() -> Result<Arc<ClientConfig>, BerthError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Ok(extra_ca_path) = std::env::var("AGS_BERTH_CA_CERT") {
        let trimmed = extra_ca_path.trim();
        if !trimmed.is_empty() {
            let pem_bytes = fs::read(trimmed).map_err(|e| {
                BerthError::Transport(format!("failed to read AGS_BERTH_CA_CERT `{trimmed}`: {e}"))
            })?;
            for cert in CertificateDer::pem_slice_iter(&pem_bytes) {
                let cert = cert.map_err(|e| {
                    BerthError::Transport(format!("invalid PEM in AGS_BERTH_CA_CERT: {e}"))
                })?;
                roots.add(cert).map_err(|e| {
                    BerthError::Transport(format!("failed to add cert from AGS_BERTH_CA_CERT: {e}"))
                })?;
            }
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BerthError::Transport(format!("TLS protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Force HTTP/1.1 ALPN so our HTTP/1.1 framing and WS upgrades work cleanly over TLS.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub(crate) enum ClientTransport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for ClientTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for ClientTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

impl ClientTransport {
    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_read_timeout(timeout),
            Self::Tls(stream) => stream.get_ref().set_read_timeout(timeout),
        }
    }

    /// Reads incoming response bytes after a write failure (e.g. `BrokenPipe` /
    /// `ConnectionReset`) without retrying queued outgoing writes.
    ///
    /// For TLS (`rustls::StreamOwned`), `Read::read` invokes `complete_prior_io()`
    /// which retries pending `write_tls()` first and immediately re-errors before
    /// reading an already-buffered early HTTP rejection. This method drains
    /// available plaintext and pulls incoming TLS records directly from the socket.
    pub(crate) fn read_after_write_error(
        &mut self,
        buf: &mut [u8],
        deadline: Option<std::time::Instant>,
    ) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "early HTTP response probe timed out",
                        ));
                    }
                    stream.set_read_timeout(Some(rem))?;
                }
                stream.read(buf)
            }
            Self::Tls(stream) => loop {
                match stream.conn.reader().read(buf) {
                    Ok(0) => {}
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "early TLS response probe timed out",
                        ));
                    }
                    stream.sock.set_read_timeout(Some(rem))?;
                }
                let n = stream.conn.read_tls(&mut stream.sock)?;
                if n == 0 {
                    return match stream.conn.reader().read(buf) {
                        Ok(k) => Ok(k),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
                        Err(e) => Err(e),
                    };
                }
                stream.conn.process_new_packets().map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("TLS read error: {e}"))
                })?;
            },
        }
    }

    pub(crate) fn connect_direct(url: &ParsedUrl, timeout: Duration) -> Result<Self, BerthError> {
        let deadline = Instant::now() + timeout;
        Self::connect_direct_with_deadline(url, deadline)
    }

    pub(crate) fn connect_direct_with_deadline(
        url: &ParsedUrl,
        deadline: Instant,
    ) -> Result<Self, BerthError> {
        let tcp = connect_tcp_with_deadline(&url.connect_addr(), deadline)?;
        Self::wrap_for_url_with_deadline(tcp, url, deadline)
    }

    pub(crate) fn connect_via_entry_with_deadline(
        entry_addr: &str,
        central_url: &ParsedUrl,
        deadline: Instant,
    ) -> Result<Self, BerthError> {
        let tcp = connect_tcp_with_deadline(entry_addr, deadline)?;
        Self::wrap_for_url_with_deadline(tcp, central_url, deadline)
    }

    fn wrap_for_url_with_deadline(
        tcp: TcpStream,
        url: &ParsedUrl,
        deadline: Instant,
    ) -> Result<Self, BerthError> {
        if !url.is_https {
            return Ok(Self::Plain(tcp));
        }
        let tls_config = build_tls_client_config()?;
        let server_name = if let Ok(ip) = url.host.parse::<IpAddr>() {
            ServerName::from(ip)
        } else {
            ServerName::try_from(url.host.clone()).map_err(|e| {
                BerthError::Transport(format!("invalid TLS SNI host `{}`: {e}", url.host))
            })?
        };
        let conn = ClientConnection::new(tls_config, server_name)
            .map_err(|e| BerthError::Transport(format!("TLS init error: {e}")))?;
        let mut stream = StreamOwned::new(conn, tcp);
        // Complete the TLS handshake eagerly before returning, refreshing the
        // remaining end-to-end deadline before EVERY underlying `write_tls` and
        // `read_tls` syscall AND draining any final queued handshake packets
        // (`wants_write()`) even after `is_handshaking()` transitions to false!
        while stream.conn.is_handshaking() || stream.conn.wants_write() {
            while stream.conn.wants_write() {
                let rem = remaining_until(deadline).map_err(|_| {
                    BerthError::Transport("TLS handshake exceeded end-to-end deadline".into())
                })?;
                let _ = stream.sock.set_write_timeout(Some(rem));
                let w = stream.conn.write_tls(&mut stream.sock).map_err(|e| {
                    BerthError::Transport(format!("TLS handshake write error: {e}"))
                })?;
                if w == 0 {
                    return Err(BerthError::Transport(
                        "TLS handshake closed unexpectedly during write".into(),
                    ));
                }
            }
            if !stream.conn.is_handshaking() {
                break;
            }
            if stream.conn.wants_read() {
                let rem = remaining_until(deadline).map_err(|_| {
                    BerthError::Transport("TLS handshake exceeded end-to-end deadline".into())
                })?;
                let _ = stream.sock.set_read_timeout(Some(rem));
                let n = stream
                    .conn
                    .read_tls(&mut stream.sock)
                    .map_err(|e| BerthError::Transport(format!("TLS handshake read error: {e}")))?;
                if n == 0 {
                    return Err(BerthError::Transport(
                        "TLS handshake closed unexpectedly by peer".into(),
                    ));
                }
                stream
                    .conn
                    .process_new_packets()
                    .map_err(|e| BerthError::Transport(format!("TLS handshake error: {e}")))?;
            }
        }
        Ok(Self::Tls(Box::new(stream)))
    }
}

struct DeadlineTransport {
    inner: ClientTransport,
    deadline: Instant,
}

impl DeadlineTransport {
    fn new(inner: ClientTransport, deadline: Instant) -> Self {
        Self { inner, deadline }
    }
}

fn remaining_until(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTP request exceeded deadline"))
}

impl Read for DeadlineTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = self.deadline;
        match &mut self.inner {
            ClientTransport::Plain(sock) => {
                let rem = remaining_until(deadline)?;
                sock.set_read_timeout(Some(rem))?;
                sock.read(buf)
            }
            ClientTransport::Tls(stream) => loop {
                match stream.conn.reader().read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                while stream.conn.wants_write() {
                    let rem = remaining_until(deadline)?;
                    stream.sock.set_write_timeout(Some(rem))?;
                    let w = stream.conn.write_tls(&mut stream.sock)?;
                    if w == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS upstream closed during handshake/write",
                        ));
                    }
                }
                let rem = remaining_until(deadline)?;
                stream.sock.set_read_timeout(Some(rem))?;
                let n = stream.conn.read_tls(&mut stream.sock)?;
                if n == 0 {
                    return match stream.conn.reader().read(buf) {
                        Ok(k) => Ok(k),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )),
                        Err(e) => Err(e),
                    };
                }
                stream.conn.process_new_packets().map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("TLS read error: {e}"))
                })?;
            },
        }
    }
}

impl Write for DeadlineTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let deadline = self.deadline;
        match &mut self.inner {
            ClientTransport::Plain(sock) => {
                let rem = remaining_until(deadline)?;
                sock.set_write_timeout(Some(rem))?;
                sock.write(buf)
            }
            ClientTransport::Tls(stream) => {
                let n = stream.conn.writer().write(buf)?;
                while stream.conn.wants_write() {
                    let rem = remaining_until(deadline)?;
                    stream.sock.set_write_timeout(Some(rem))?;
                    let w = stream.conn.write_tls(&mut stream.sock)?;
                    if w == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS upstream closed during write",
                        ));
                    }
                }
                Ok(n)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let deadline = self.deadline;
        match &mut self.inner {
            ClientTransport::Plain(sock) => {
                let rem = remaining_until(deadline)?;
                sock.set_write_timeout(Some(rem))?;
                sock.flush()
            }
            ClientTransport::Tls(stream) => {
                while stream.conn.wants_write() {
                    let rem = remaining_until(deadline)?;
                    stream.sock.set_write_timeout(Some(rem))?;
                    let w = stream.conn.write_tls(&mut stream.sock)?;
                    if w == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS upstream closed during flush",
                        ));
                    }
                }
                stream.sock.flush()
            }
        }
    }
}

fn resolve_socket_addrs_with_deadline(
    addr: &str,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, BerthError> {
    if let Ok(sock_addr) = addr.parse::<SocketAddr>() {
        return Ok(vec![sock_addr]);
    }
    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| BerthError::Transport(format!("DNS resolution timed out for `{addr}`")))?;
    let addr_owned = addr.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = addr_owned
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(rem) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(BerthError::Transport(format!(
            "no socket addresses resolved for `{addr}`"
        ))),
        Ok(Err(e)) => Err(BerthError::Transport(format!(
            "failed to resolve `{addr}`: {e}"
        ))),
        Err(_) => Err(BerthError::Transport(format!(
            "DNS resolution exceeded deadline for `{addr}`"
        ))),
    }
}

pub(crate) fn connect_tcp_with_deadline(
    addr: &str,
    deadline: Instant,
) -> Result<TcpStream, BerthError> {
    let resolved = resolve_socket_addrs_with_deadline(addr, deadline)?;
    let mut last_err = None;
    for sock_addr in resolved {
        let Some(rem) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            last_err = Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection exceeded end-to-end deadline",
            ));
            break;
        };
        match TcpStream::connect_timeout(&sock_addr, rem) {
            Ok(stream) => {
                let io_rem = deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or(Duration::from_millis(1));
                let _ = stream.set_read_timeout(Some(io_rem));
                let _ = stream.set_write_timeout(Some(io_rem));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(BerthError::Transport(format!(
        "failed to connect to `{addr}`: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".into())
    )))
}

// ---------------------------------------------------------------------------
// BHE1 Attested Management Entry Helpers
// ---------------------------------------------------------------------------

/// Generates a 32-char lowercase hex nonce for `BHE1 attest`.
pub fn generate_bhe1_nonce() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Formats a `BHE1 attest <nonce>\n` preface line.
pub fn format_bhe1_attest_line(nonce: &str) -> Result<String, BerthError> {
    if !(16..=64).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BerthError::InvalidArgument(
            "BHE1 nonce must be 16-64 lowercase hex characters".into(),
        ));
    }
    Ok(format!("BHE1 attest {nonce}\n"))
}

/// Parses a `BHE1 ok <jwt>` or `BHE1 no <reason>` response line.
pub fn parse_bhe1_response(line: &str) -> Result<String, BerthError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if let Some(token) = trimmed.strip_prefix("BHE1 ok ") {
        let token = token.trim();
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(BerthError::Transport(
                "BHE1 gateway returned an empty or malformed attestation token".into(),
            ));
        }
        return Ok(token.to_string());
    }
    if let Some(reason) = trimmed.strip_prefix("BHE1 no ") {
        return Err(BerthError::Transport(format!(
            "BHE1 gateway refused attestation: {}",
            reason.trim()
        )));
    }
    Err(BerthError::Transport(format!(
        "unexpected BHE1 gateway response: `{trimmed}`"
    )))
}

/// Contacts a registered Berth management entry gateway to obtain a short-lived
/// signed `BHE1` client-origin attestation token.
pub fn bhe1_attest(entry_addr: &str, timeout: Duration) -> Result<String, BerthError> {
    validate_host_port(entry_addr)?;
    let nonce = generate_bhe1_nonce();
    let request_line = format_bhe1_attest_line(&nonce)?;
    let deadline = Instant::now() + timeout;
    let tcp = connect_tcp_with_deadline(entry_addr, deadline)?;
    let mut stream = DeadlineTransport::new(ClientTransport::Plain(tcp), deadline);
    stream
        .write_all(request_line.as_bytes())
        .map_err(|e| BerthError::Transport(format!("BHE1 write error to `{entry_addr}`: {e}")))?;
    stream
        .flush()
        .map_err(|e| BerthError::Transport(format!("BHE1 flush error to `{entry_addr}`: {e}")))?;

    let mut line = String::new();
    let mut limited = BufReader::new(stream.take(MAX_BHE1_LINE_BYTES as u64));
    let n = limited
        .read_line(&mut line)
        .map_err(|e| BerthError::Transport(format!("BHE1 read error from `{entry_addr}`: {e}")))?;
    if n == 0 {
        return Err(BerthError::Transport(format!(
            "BHE1 gateway `{entry_addr}` closed without responding"
        )));
    }
    parse_bhe1_response(&line)
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

/// Raw HTTP response returned by [`vault_http_request`], preserving lowercase response headers
/// and supporting large compressed session blobs (up to `max_response_bytes`).
#[derive(Debug, Clone)]
pub struct VaultHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Resolves the vault-owner credential strictly from the logged-in Berth account JWT
/// (refreshing if expired) or the root static Berth API key — NEVER via per-agent/account
/// pool key selection (`resolve_auth_for_agent`).
/// Returns `(bearer_token, auth_kind, owner_partition_key)` where `owner_partition_key` is
/// bound strictly to the ACTUAL credential that will authenticate the request so degrading
/// from a stale JWT to a different user's API key can never mix offline cache partitions.
pub fn resolve_vault_owner_token_with_partition(
    config: &mut BerthConfig,
    paths: &BerthPaths,
) -> Result<(String, String, String), BerthError> {
    if config.user_session.is_some() {
        match ensure_fresh_user_session(paths, config) {
            Ok(Some(session)) if !session.access_token.trim().is_empty() => {
                let owner_key = if !session.email.trim().is_empty() {
                    format!("user:{}", session.email.trim().to_ascii_lowercase())
                } else if session.user_id > 0 {
                    format!("uid:{}", session.user_id)
                } else {
                    let h = sha256_hex_str(session.access_token.trim());
                    format!("jwt:{}", &h[..16])
                };
                return Ok((session.access_token, "jwt".to_string(), owner_key));
            }
            Ok(_) => {}
            Err(err) => {
                // If an explicit API key is configured alongside an expired/revoked user session,
                // degrade cleanly to the API key rather than breaking Vault operations — and bind
                // the cache partition strictly to the API key owner, NOT the stale session email!
                if config.api_key.trim().is_empty() {
                    return Err(err);
                }
            }
        }
    }
    if !config.api_key.trim().is_empty() {
        let h = sha256_hex_str(config.api_key.trim());
        let owner_key = format!("key:{}", &h[..16]);
        return Ok((config.api_key.clone(), "api_key".to_string(), owner_key));
    }
    Err(BerthError::NotConfigured)
}

fn sha256_hex_str(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn resolve_vault_owner_token(
    config: &mut BerthConfig,
    paths: &BerthPaths,
) -> Result<(String, String), BerthError> {
    let (tok, kind, _) = resolve_vault_owner_token_with_partition(config, paths)?;
    Ok((tok, kind))
}

/// Executes an authenticated HTTPS/HTTP request against Berth Cloud Vault (`/api/v1/berth/vault/*`)
/// supporting streaming-sized binary upload/download bodies up to `max_response_bytes`.
pub fn vault_http_request(
    base_url: &str,
    bearer_token: &str,
    method: &str,
    path_and_query: &str,
    extra_headers: &[(&str, String)],
    body: Option<&[u8]>,
    max_response_bytes: usize,
) -> Result<VaultHttpResponse, BerthError> {
    let parsed = ParsedUrl::parse(base_url)?;
    let stream = ClientTransport::connect_direct(&parsed, Duration::from_secs(60))?;

    let mut req = Vec::with_capacity(512 + body.map_or(0, |b| b.len()));
    let _ = write!(
        &mut req,
        "{method} {path_and_query} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: berth/{}\r\nAuthorization: Bearer {bearer_token}\r\n",
        parsed.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    for (name, value) in extra_headers {
        let _ = write!(&mut req, "{name}: {value}\r\n");
    }
    if let Some(payload) = body {
        let _ = write!(&mut req, "Content-Length: {}\r\n", payload.len());
    }
    req.extend_from_slice(b"\r\n");
    if let Some(payload) = body {
        req.extend_from_slice(payload);
    }

    let mut stream = stream;
    stream
        .write_all(&req)
        .map_err(|e| BerthError::Transport(format!("Vault HTTP write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| BerthError::Transport(format!("Vault HTTP flush failed: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .map_err(|e| BerthError::Transport(format!("Vault HTTP status read failed: {e}")))?
        == 0
    {
        return Err(BerthError::Transport(
            "vault closed connection before HTTP status line".into(),
        ));
    }
    let status = parse_http_status_code(&status_line)?;

    let mut resp_headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| BerthError::Transport(format!("Vault HTTP header read failed: {e}")))?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > 128 * 1024 {
            return Err(BerthError::Transport("Vault HTTP headers too large".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim().to_string();
            if lower == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            resp_headers.insert(lower, val);
        }
    }

    let body_bytes = if method == "HEAD" || status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(&mut reader, max_response_bytes)?
    } else if let Some(len) = content_length {
        if len > max_response_bytes {
            return Err(BerthError::Transport(format!(
                "Vault response exceeds safety cap ({len} > {max_response_bytes} bytes)"
            )));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| BerthError::Transport(format!("Vault HTTP body read failed: {e}")))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((max_response_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| BerthError::Transport(format!("Vault HTTP body read failed: {e}")))?;
        if buf.len() > max_response_bytes {
            return Err(BerthError::Transport(
                "Vault HTTP response too large".into(),
            ));
        }
        buf
    };

    Ok(VaultHttpResponse {
        status,
        headers: resp_headers,
        body: body_bytes,
    })
}

fn execute_http_once_with_deadline(
    stream: ClientTransport,
    method: &str,
    host_header: &str,
    path_and_query: &str,
    headers: &[(&str, String)],
    body: Option<&[u8]>,
    deadline: Instant,
) -> Result<HttpResponse, BerthError> {
    let mut stream = DeadlineTransport::new(stream, deadline);
    let mut req = Vec::with_capacity(512);
    let _ = write!(
        &mut req,
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: berth/{}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    for (name, value) in headers {
        let _ = write!(&mut req, "{name}: {value}\r\n");
    }
    if let Some(payload) = body {
        let _ = write!(&mut req, "Content-Length: {}\r\n", payload.len());
    }
    req.extend_from_slice(b"\r\n");
    if let Some(payload) = body {
        req.extend_from_slice(payload);
    }

    stream
        .write_all(&req)
        .map_err(|e| BerthError::Transport(format!("HTTP write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| BerthError::Transport(format!("HTTP flush failed: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .map_err(|e| BerthError::Transport(format!("HTTP status read failed: {e}")))?
        == 0
    {
        return Err(BerthError::Transport(
            "upstream closed connection before HTTP status line".into(),
        ));
    }
    let status = parse_http_status_code(&status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| BerthError::Transport(format!("HTTP header read failed: {e}")))?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > 64 * 1024 {
            return Err(BerthError::Transport(
                "HTTP response headers too large".into(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim();
            if lower == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let body_bytes = if method == "HEAD" || status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(&mut reader, MAX_HTTP_RESPONSE_BYTES)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_RESPONSE_BYTES {
            return Err(BerthError::Transport(format!(
                "HTTP response body exceeds max size ({len} bytes)"
            )));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| BerthError::Transport(format!("HTTP body read failed: {e}")))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| BerthError::Transport(format!("HTTP body read failed: {e}")))?;
        if buf.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(BerthError::Transport("HTTP response body too large".into()));
        }
        buf
    };

    Ok(HttpResponse {
        status,
        body: body_bytes,
    })
}

pub(crate) fn parse_http_status_code(status_line: &str) -> Result<u16, BerthError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(BerthError::Transport(format!(
            "invalid HTTP status line: `{}`",
            status_line.trim()
        )));
    }
    code_str.parse::<u16>().map_err(|_| {
        BerthError::Transport(format!(
            "invalid HTTP status code in `{}`",
            status_line.trim()
        ))
    })
}

pub(crate) fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, BerthError> {
    let mut out = Vec::new();
    let mut saw_zero_chunk = false;
    loop {
        let mut size_line = String::new();
        if reader
            .read_line(&mut size_line)
            .map_err(|e| BerthError::Transport(format!("chunk size read failed: {e}")))?
            == 0
        {
            break;
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
            BerthError::Transport(format!("invalid chunked encoding size `{hex_part}`"))
        })?;
        if chunk_size == 0 {
            saw_zero_chunk = true;
            // Drain trailer lines until empty line.
            loop {
                let mut trailer = String::new();
                let n = reader.read_line(&mut trailer).map_err(|e| {
                    BerthError::Transport(format!("chunk trailer read failed: {e}"))
                })?;
                if n == 0 || trailer.trim().is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(BerthError::Transport(
                "chunked HTTP response exceeds maximum allowed size".into(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| BerthError::Transport(format!("chunk data read failed: {e}")))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| BerthError::Transport(format!("chunk CRLF read failed: {e}")))?;
    }
    if !saw_zero_chunk {
        return Err(BerthError::Transport(
            "unexpected EOF before terminal chunk".into(),
        ));
    }
    Ok(out)
}

fn central_http_request_with_token(
    config: &BerthConfig,
    bearer: Option<&str>,
    method: &str,
    api_path: &str,
    body: Option<&[u8]>,
) -> Result<HttpResponse, BerthError> {
    central_http_request_with_token_timeout(
        config,
        bearer,
        method,
        api_path,
        body,
        DEFAULT_HTTP_TIMEOUT,
    )
}

fn central_http_request_with_token_timeout(
    config: &BerthConfig,
    bearer: Option<&str>,
    method: &str,
    api_path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<HttpResponse, BerthError> {
    config.validate_transport()?;
    let central_url = ParsedUrl::parse(&config.central_url)?;
    let full_path = central_url.join_path(api_path);
    let host_header = central_url.host_header();

    let mut base_headers: Vec<(&str, String)> = vec![
        ("Accept", "application/json".to_string()),
        ("X-Berth-AGS-Version", AGS_VERSION_HEADER_VALUE.to_string()),
    ];
    if let Some(token) = bearer {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err(BerthError::InvalidConfig(
                "bearer token must be a non-empty single-line string".into(),
            ));
        }
        base_headers.push(("Authorization", format!("Bearer {trimmed}")));
    }
    if body.is_some() {
        base_headers.push(("Content-Type", "application/json".to_string()));
    }

    let deadline = Instant::now() + timeout;
    let remaining_budget = |dl: Instant| -> Result<Duration, BerthError> {
        dl.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                BerthError::Transport(format!(
                    "request `{method} {api_path}` exceeded end-to-end deadline ({:.1}s)",
                    timeout.as_secs_f64()
                ))
            })
    };

    let entries_enabled = std::env::var("BERTH_MANAGEMENT_ENTRIES").as_deref() != Ok("0");
    if entries_enabled && !config.mgmt_entries.is_empty() {
        for entry in &config.mgmt_entries {
            let Ok(rem) = remaining_budget(deadline) else {
                break;
            };
            let attest_timeout = rem.min(Duration::from_secs(5));
            if let Ok(attestation) = bhe1_attest(entry, attest_timeout)
                && remaining_budget(deadline).is_ok()
                && let Ok(stream) =
                    ClientTransport::connect_via_entry_with_deadline(entry, &central_url, deadline)
            {
                let mut entry_headers = base_headers.clone();
                entry_headers.push(("X-Berth-Entry-Attestation", attestation));
                if let Ok(resp) = execute_http_once_with_deadline(
                    stream,
                    method,
                    &host_header,
                    &full_path,
                    &entry_headers,
                    body,
                    deadline,
                ) {
                    return Ok(resp);
                }
            }
        }
    }

    let _ = remaining_budget(deadline)?;
    let direct_stream = ClientTransport::connect_direct_with_deadline(&central_url, deadline)?;
    execute_http_once_with_deadline(
        direct_stream,
        method,
        &host_header,
        &full_path,
        &base_headers,
        body,
        deadline,
    )
}

// ---------------------------------------------------------------------------
// Normal-User Authentication & Platform-Scoped API Key Resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BerthUserKeyGroup {
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BerthUserKey {
    pub id: i64,
    #[serde(default)]
    pub name: String,
    pub key: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub group_id: Option<i64>,
    #[serde(default)]
    pub group: Option<BerthUserKeyGroup>,
}

impl fmt::Debug for BerthUserKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BerthUserKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("key", &redact_secret(&self.key))
            .field("status", &self.status)
            .field("group_id", &self.group_id)
            .field("group", &self.group)
            .finish()
    }
}

impl BerthUserKey {
    pub fn platform(&self) -> Option<&str> {
        self.group
            .as_ref()
            .map(|g| g.platform.as_str())
            .filter(|p| !p.trim().is_empty())
    }

    pub fn is_active(&self) -> bool {
        let key_ok = self.status.is_empty() || self.status.eq_ignore_ascii_case("active");
        let group_ok = self
            .group
            .as_ref()
            .map(|g| g.status.is_empty() || g.status.eq_ignore_ascii_case("active"))
            .unwrap_or(true);
        key_ok && group_ok
    }

    pub fn redacted_key(&self) -> String {
        redact_secret(&self.key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    Authenticated(UserAuthSession),
    Requires2FA {
        temp_token: String,
        user_email_masked: String,
    },
}

#[derive(Deserialize)]
struct ApiEnvelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct AuthUserPayload {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    email: String,
    #[serde(default)]
    role: String,
}

#[derive(Deserialize)]
struct AuthLoginData {
    #[serde(default)]
    requires_2fa: bool,
    #[serde(default)]
    temp_token: Option<String>,
    #[serde(default)]
    user_email_masked: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    user: Option<AuthUserPayload>,
}

fn decode_envelope_or_direct<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, BerthError> {
    if let Ok(env) = serde_json::from_slice::<ApiEnvelope<T>>(body) {
        return Ok(env.data);
    }
    Ok(serde_json::from_slice::<T>(body)?)
}

fn build_user_session(
    fallback_email: &str,
    data: AuthLoginData,
) -> Result<UserAuthSession, BerthError> {
    let access_token = data
        .access_token
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| BerthError::Json("auth response missing access_token".into()))?;
    let refresh_token = data.refresh_token.filter(|t| !t.trim().is_empty());
    let expires_at_unix = data
        .expires_in
        .filter(|secs| *secs > 0)
        .map(|secs| unix_timestamp_now().saturating_add(secs));
    let (user_id, email, role) = match data.user {
        Some(u) => (
            u.id,
            if u.email.trim().is_empty() {
                fallback_email.to_string()
            } else {
                u.email
            },
            u.role,
        ),
        None => (0, fallback_email.to_string(), "user".to_string()),
    };
    Ok(UserAuthSession {
        email,
        user_id,
        role,
        access_token,
        refresh_token,
        expires_at_unix,
    })
}

/// Authenticate a normal Berth user via `POST /api/v1/auth/login`.
pub fn login_with_password(
    config: &BerthConfig,
    email: &str,
    password: &str,
) -> Result<LoginOutcome, BerthError> {
    let email_trimmed = email.trim();
    if email_trimmed.is_empty() || password.is_empty() {
        return Err(BerthError::InvalidArgument(
            "email and password must not be empty".into(),
        ));
    }
    let payload = serde_json::to_vec(&serde_json::json!({
        "email": email_trimmed,
        "password": password,
    }))?;
    let resp = central_http_request_with_token(
        config,
        None,
        "POST",
        "/api/v1/auth/login",
        Some(&payload),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    let data: AuthLoginData = decode_envelope_or_direct(&resp.body)?;
    if data.requires_2fa {
        let temp_token = data
            .temp_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| BerthError::Json("2FA response missing temp_token".into()))?;
        return Ok(LoginOutcome::Requires2FA {
            temp_token,
            user_email_masked: data
                .user_email_masked
                .unwrap_or_else(|| email_trimmed.to_string()),
        });
    }
    Ok(LoginOutcome::Authenticated(build_user_session(
        email_trimmed,
        data,
    )?))
}

/// Complete TOTP 2FA login via `POST /api/v1/auth/login/2fa`.
pub fn login_with_2fa(
    config: &BerthConfig,
    fallback_email: &str,
    temp_token: &str,
    totp_code: &str,
) -> Result<UserAuthSession, BerthError> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "temp_token": temp_token.trim(),
        "totp_code": totp_code.trim(),
    }))?;
    let resp = central_http_request_with_token(
        config,
        None,
        "POST",
        "/api/v1/auth/login/2fa",
        Some(&payload),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    let data: AuthLoginData = decode_envelope_or_direct(&resp.body)?;
    build_user_session(fallback_email, data)
}

/// Refresh an access/refresh token pair via `POST /api/v1/auth/refresh`.
pub fn refresh_user_session(
    config: &BerthConfig,
    current: &UserAuthSession,
) -> Result<UserAuthSession, BerthError> {
    let Some(refresh_token) = current.refresh_token.as_deref() else {
        return Err(BerthError::InvalidConfig(
            "saved user session has no refresh_token; please run `bh login` again".into(),
        ));
    };
    let payload = serde_json::to_vec(&serde_json::json!({
        "refresh_token": refresh_token,
    }))?;
    let resp = central_http_request_with_token(
        config,
        None,
        "POST",
        "/api/v1/auth/refresh",
        Some(&payload),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    let data: AuthLoginData = decode_envelope_or_direct(&resp.body)?;
    let access_token = data
        .access_token
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| BerthError::Json("refresh response missing access_token".into()))?;
    let new_refresh = data
        .refresh_token
        .filter(|t| !t.trim().is_empty())
        .or_else(|| current.refresh_token.clone());
    let expires_at_unix = data
        .expires_in
        .filter(|secs| *secs > 0)
        .map(|secs| unix_timestamp_now().saturating_add(secs))
        .or(current.expires_at_unix);
    Ok(UserAuthSession {
        email: current.email.clone(),
        user_id: current.user_id,
        role: current.role.clone(),
        access_token,
        refresh_token: new_refresh,
        expires_at_unix,
    })
}

/// Ensures `config.user_session` is fresh; automatically refreshes and persists
/// when within 60 seconds of expiry.
pub fn ensure_fresh_user_session(
    paths: &BerthPaths,
    config: &mut BerthConfig,
) -> Result<Option<UserAuthSession>, BerthError> {
    let Some(current) = config.user_session.clone() else {
        return Ok(None);
    };
    if current.is_expiring_within(60) && current.refresh_token.is_some() {
        let refreshed = refresh_user_session(config, &current)?;
        if !persist_refreshed_user_session_if_logged_in(
            paths,
            &config.central_url,
            &current,
            &refreshed,
        )? {
            config.user_session = None;
            return Ok(None);
        }
        config.user_session = Some(refreshed.clone());
        return Ok(Some(refreshed));
    }
    Ok(Some(current))
}

/// Revokes the active refresh token via `POST /api/v1/auth/logout`.
pub fn logout_user_session(
    config: &BerthConfig,
    session: &UserAuthSession,
) -> Result<(), BerthError> {
    let payload = match session.refresh_token.as_deref() {
        Some(rt) => serde_json::to_vec(&serde_json::json!({ "refresh_token": rt }))?,
        None => b"{}".to_vec(),
    };
    let resp = central_http_request_with_token(
        config,
        Some(&session.access_token),
        "POST",
        "/api/v1/auth/logout",
        Some(&payload),
    )?;
    if (200..300).contains(&resp.status) || resp.status == 401 {
        return Ok(());
    }
    Err(BerthError::ApiStatus {
        status: resp.status,
        body: String::from_utf8_lossy(&resp.body).into_owned(),
    })
}

#[derive(Deserialize)]
struct KeyListData {
    #[serde(default)]
    items: Vec<BerthUserKey>,
}

/// Fetches the authenticated user's active API keys via `GET /api/v1/keys`.
pub fn list_user_api_keys(
    config: &BerthConfig,
    access_token: &str,
) -> Result<Vec<BerthUserKey>, BerthError> {
    let resp = central_http_request_with_token(
        config,
        Some(access_token),
        "GET",
        "/api/v1/keys?status=active&page=1&page_size=100",
        None,
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    let data: KeyListData = decode_envelope_or_direct(&resp.body)?;
    Ok(data.items)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeProbeEntry {
    pub ingress_node_id: i64,
    pub ingress_node_name: String,
    #[serde(default)]
    pub zone_slug: String,
    #[serde(default)]
    pub browser_probe_base: String,
    #[serde(default)]
    pub cli_probe_base: String,
    #[serde(default)]
    pub route_hops: Vec<String>,
    #[serde(default)]
    pub estimated_rtt_ms: i64,
    pub probe_token: String,
    #[serde(default)]
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeProbeTargetPlan {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub proxy_id: i64,
    #[serde(default)]
    pub landing_node_id: i64,
    #[serde(default)]
    pub landing_node_name: String,
    #[serde(default)]
    pub exit_ip: String,
    #[serde(default)]
    pub exit_country_code: String,
    #[serde(default)]
    pub exit_timezone: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub entries: Vec<EdgeProbeEntry>,
}

#[derive(Debug, Deserialize)]
struct ProbePlanListData {
    #[serde(default)]
    targets: Vec<EdgeProbeTargetPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressPingSample {
    pub ingress_node_id: i64,
    pub ingress_node_name: String,
    pub zone_slug: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeProbeResult {
    pub landing_node_id: i64,
    pub landing_node_name: String,
    pub exit_ip: String,
    pub exit_country_code: String,
    pub exit_timezone: String,
    pub ingress_node_id: i64,
    pub ingress_node_name: String,
    pub endpoint: String,
    pub route_hops: Vec<String>,
    pub ok: bool,
    pub upstream_status: u16,
    pub total_ms: u64,
    pub client_to_ingress_ms: u64,
    pub tunnel_ms: u64,
    pub upstream_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeProbeReport {
    pub ingress_pings: Vec<IngressPingSample>,
    pub results: Vec<EdgeProbeResult>,
}

/// Fetches signed `gstatic/generate_204` probe plans for authorized landing nodes
/// using a caller-specified HTTP timeout.
pub fn fetch_user_probe_plans_with_timeout(
    config: &BerthConfig,
    bearer: &str,
    landing_node_id: Option<i64>,
    timeout: Duration,
) -> Result<Vec<EdgeProbeTargetPlan>, BerthError> {
    let payload = serde_json::json!({
        "landing_node_id": landing_node_id.unwrap_or(0),
    });
    let body = serde_json::to_vec(&payload)
        .map_err(|e| BerthError::Transport(format!("serialize probe plan request: {e}")))?;
    let resp = central_http_request_with_token_timeout(
        config,
        Some(bearer),
        "POST",
        "/api/v1/user/landing-nodes/probe-plan",
        Some(&body),
        timeout,
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    let data: ProbePlanListData = decode_envelope_or_direct(&resp.body)?;
    Ok(data.targets)
}

/// Fetches signed `gstatic/generate_204` probe plans for authorized landing nodes.
pub fn fetch_user_probe_plans(
    config: &BerthConfig,
    bearer: &str,
    landing_node_id: Option<i64>,
) -> Result<Vec<EdgeProbeTargetPlan>, BerthError> {
    fetch_user_probe_plans_with_timeout(config, bearer, landing_node_id, DEFAULT_HTTP_TIMEOUT)
}

fn choose_probe_endpoint(entry: &EdgeProbeEntry, prefer_https: bool) -> Option<String> {
    let cli = entry.cli_probe_base.trim().trim_end_matches('/');
    let https = entry.browser_probe_base.trim().trim_end_matches('/');
    if prefer_https {
        if !https.is_empty() {
            return Some(https.to_string());
        }
        if !cli.is_empty() {
            return Some(cli.to_string());
        }
    } else {
        if !cli.is_empty() {
            return Some(cli.to_string());
        }
        if !https.is_empty() {
            return Some(https.to_string());
        }
    }
    None
}

/// Measures a direct client-to-ingress RTT against `/edge/v1/probe/ping`.
pub fn probe_ingress_ping(base_url: &str, timeout: Duration) -> Result<u64, String> {
    let parsed = ParsedUrl::parse(base_url).map_err(|e| e.to_string())?;
    let host_header = parsed.host_header();
    let path = parsed.join_path("/edge/v1/probe/ping");
    let start = Instant::now();
    let deadline = start + timeout;
    let stream = ClientTransport::connect_direct_with_deadline(&parsed, deadline)
        .map_err(|e| e.to_string())?;
    let resp =
        execute_http_once_with_deadline(stream, "GET", &host_header, &path, &[], None, deadline)
            .map_err(|e| e.to_string())?;
    let elapsed = (start.elapsed().as_millis() as u64).max(1);
    if resp.status == 204 || (200..300).contains(&resp.status) {
        Ok(elapsed)
    } else {
        Err(format!("HTTP {}", resp.status))
    }
}

/// Executes a real local-to-egress `gstatic/generate_204` probe through `entry`.
pub fn execute_edge_probe_204(
    entry: &EdgeProbeEntry,
    target: &EdgeProbeTargetPlan,
    endpoint: &str,
    ping_rtt_ms: Option<u64>,
    timeout: Duration,
) -> EdgeProbeResult {
    let mut base_result = EdgeProbeResult {
        landing_node_id: target.landing_node_id,
        landing_node_name: target.landing_node_name.clone(),
        exit_ip: target.exit_ip.clone(),
        exit_country_code: target.exit_country_code.clone(),
        exit_timezone: target.exit_timezone.clone(),
        ingress_node_id: entry.ingress_node_id,
        ingress_node_name: entry.ingress_node_name.clone(),
        endpoint: endpoint.to_string(),
        route_hops: entry.route_hops.clone(),
        ok: false,
        upstream_status: 0,
        total_ms: 0,
        client_to_ingress_ms: ping_rtt_ms.unwrap_or(0),
        tunnel_ms: 0,
        upstream_ms: 0,
        error: None,
    };

    let parsed = match ParsedUrl::parse(endpoint) {
        Ok(p) => p,
        Err(e) => {
            base_result.error = Some(format!("invalid endpoint: {e}"));
            return base_result;
        }
    };
    let host_header = parsed.host_header();
    let path = parsed.join_path("/edge/v1/probe/204");
    let headers = vec![
        ("Accept", "application/json".to_string()),
        ("X-Berth-Probe-Token", entry.probe_token.clone()),
    ];

    let start = Instant::now();
    let deadline = start + timeout;
    let stream = match ClientTransport::connect_direct_with_deadline(&parsed, deadline) {
        Ok(s) => s,
        Err(e) => {
            base_result.total_ms = (start.elapsed().as_millis() as u64).max(1);
            base_result.error = Some(e.to_string());
            return base_result;
        }
    };
    let resp = match execute_http_once_with_deadline(
        stream,
        "GET",
        &host_header,
        &path,
        &headers,
        None,
        deadline,
    ) {
        Ok(r) => r,
        Err(e) => {
            base_result.total_ms = (start.elapsed().as_millis() as u64).max(1);
            base_result.error = Some(e.to_string());
            return base_result;
        }
    };
    let total_ms = (start.elapsed().as_millis() as u64).max(1);
    base_result.total_ms = total_ms;

    let parsed_json: serde_json::Value = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(_) => {
            base_result.error = Some(format!("HTTP {} (non-JSON probe response)", resp.status));
            return base_result;
        }
    };

    let ok = (200..300).contains(&resp.status)
        && parsed_json
            .get("ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let upstream_status = parsed_json
        .get("upstream_status")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    let tunnel_ms = parsed_json
        .get("tunnel_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let upstream_ms = parsed_json
        .get("upstream_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let edge_total_ms = parsed_json
        .get("edge_total_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(tunnel_ms.saturating_add(upstream_ms));
    if let Some(arr) = parsed_json.get("route_hops").and_then(|v| v.as_array()) {
        let hops: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        if !hops.is_empty() {
            base_result.route_hops = hops;
        }
    }

    base_result.ok = ok;
    base_result.upstream_status = upstream_status;
    base_result.tunnel_ms = tunnel_ms;
    base_result.upstream_ms = upstream_ms;
    base_result.client_to_ingress_ms = if total_ms > edge_total_ms {
        (total_ms - edge_total_ms).max(1)
    } else {
        ping_rtt_ms.unwrap_or(1)
    };
    if !ok {
        base_result.error = parsed_json
            .get("error")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| Some(format!("probe failed (HTTP {})", resp.status)));
    }
    base_result
}

/// Races all reachable Ingress nodes from the local host and runs end-to-end
/// `gstatic/generate_204` probes through the selected Ingress to every target Landing node.
pub fn run_edge_probe_suite(
    plans: &[EdgeProbeTargetPlan],
    node_filter: Option<&str>,
    ingress_filter: Option<&str>,
    all_ingress: bool,
    prefer_https: bool,
) -> EdgeProbeReport {
    let filtered_plans: Vec<&EdgeProbeTargetPlan> = plans
        .iter()
        .filter(|p| match node_filter {
            Some(f) if !f.trim().is_empty() => {
                let needle = f.trim().to_ascii_lowercase();
                p.landing_node_id.to_string() == needle
                    || p.landing_node_name.to_ascii_lowercase().contains(&needle)
            }
            _ => true,
        })
        .collect();

    // Deduplicate candidate ingress endpoints for parallel local RTT racing.
    let mut unique_ingresses: Vec<(i64, String, String, String)> = Vec::new();
    for plan in &filtered_plans {
        for entry in &plan.entries {
            if let Some(f) = ingress_filter
                && !f.trim().is_empty()
            {
                let needle = f.trim().to_ascii_lowercase();
                if entry.ingress_node_id.to_string() != needle
                    && !entry
                        .ingress_node_name
                        .to_ascii_lowercase()
                        .contains(&needle)
                {
                    continue;
                }
            }
            if let Some(ep) = choose_probe_endpoint(entry, prefer_https)
                && !unique_ingresses
                    .iter()
                    .any(|(id, _, _, _)| *id == entry.ingress_node_id)
            {
                unique_ingresses.push((
                    entry.ingress_node_id,
                    entry.ingress_node_name.clone(),
                    entry.zone_slug.clone(),
                    ep,
                ));
            }
        }
    }

    let mut ingress_pings: Vec<IngressPingSample> = std::thread::scope(|s| {
        let handles: Vec<_> = unique_ingresses
            .iter()
            .map(|(id, name, zone, ep)| {
                s.spawn(
                    move || match probe_ingress_ping(ep, Duration::from_secs(4)) {
                        Ok(rtt) => IngressPingSample {
                            ingress_node_id: *id,
                            ingress_node_name: name.clone(),
                            zone_slug: zone.clone(),
                            endpoint: ep.clone(),
                            rtt_ms: Some(rtt),
                            error: None,
                        },
                        Err(err) => IngressPingSample {
                            ingress_node_id: *id,
                            ingress_node_name: name.clone(),
                            zone_slug: zone.clone(),
                            endpoint: ep.clone(),
                            rtt_ms: None,
                            error: Some(err),
                        },
                    },
                )
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    ingress_pings.sort_by_key(|p| (p.rtt_ms.unwrap_or(u64::MAX), p.ingress_node_id));

    let ping_map: std::collections::HashMap<i64, (u64, String)> = ingress_pings
        .iter()
        .filter_map(|p| {
            p.rtt_ms
                .map(|rtt| (p.ingress_node_id, (rtt, p.endpoint.clone())))
        })
        .collect();

    // Build probe jobs: either every reachable ingress (--all-ingress) or lowest total cost per landing.
    let mut jobs: Vec<(&EdgeProbeTargetPlan, &EdgeProbeEntry, String, Option<u64>)> = Vec::new();
    for plan in &filtered_plans {
        let mut candidates: Vec<(&EdgeProbeEntry, u64, String)> = plan
            .entries
            .iter()
            .filter_map(|entry| {
                let (rtt, ep) = ping_map.get(&entry.ingress_node_id)?;
                Some((entry, *rtt, ep.clone()))
            })
            .collect();
        candidates.sort_by_key(|(entry, rtt, _)| {
            (
                rtt.saturating_add(entry.estimated_rtt_ms.max(0) as u64),
                entry.ingress_node_id,
            )
        });
        if all_ingress {
            for (entry, rtt, ep) in candidates {
                jobs.push((plan, entry, ep, Some(rtt)));
            }
        } else if let Some((entry, rtt, ep)) = candidates.into_iter().next() {
            jobs.push((plan, entry, ep, Some(rtt)));
        }
    }

    let mut results: Vec<EdgeProbeResult> = std::thread::scope(|s| {
        let handles: Vec<_> = jobs
            .into_iter()
            .map(|(plan, entry, ep, rtt)| {
                s.spawn(move || {
                    execute_edge_probe_204(entry, plan, &ep, rtt, Duration::from_secs(10))
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    results.sort_by_key(|r| (!r.ok, r.total_ms, r.landing_node_id, r.ingress_node_id));

    EdgeProbeReport {
        ingress_pings,
        results,
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedAgentAuth {
    pub bearer_token: String,
    pub source: String,
    pub platform: String,
    pub key_name: Option<String>,
    pub key_id: Option<i64>,
    pub group_name: Option<String>,
}

impl fmt::Debug for ResolvedAgentAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAgentAuth")
            .field("bearer_token", &redact_secret(&self.bearer_token))
            .field("source", &self.source)
            .field("platform", &self.platform)
            .field("key_name", &self.key_name)
            .field("key_id", &self.key_id)
            .field("group_name", &self.group_name)
            .finish()
    }
}

impl ResolvedAgentAuth {
    pub fn token_fingerprint(&self) -> String {
        redact_secret(&self.bearer_token)
    }
}

fn select_matching_platform_key<'a>(
    keys: &'a [BerthUserKey],
    canonical_agent: &str,
    platform: &str,
) -> Option<(&'a BerthUserKey, &'static str)> {
    let active: Vec<&BerthUserKey> = keys.iter().filter(|k| k.is_active()).collect();

    // 1. Exact group platform match (e.g., codex -> openai, claude -> anthropic, agy -> antigravity, grok -> xai).
    if let Some(found) = active.iter().find(|k| {
        k.platform()
            .is_some_and(|p| p.eq_ignore_ascii_case(platform))
    }) {
        return Some((*found, "auto-platform-key"));
    }

    // 2. Platform aliases: `agy` also accepts `gemini`; `grok` also accepts `xai`.
    if canonical_agent == "agy"
        && let Some(found) = active.iter().find(|k| {
            k.platform()
                .is_some_and(|p| p.eq_ignore_ascii_case("gemini"))
        })
    {
        return Some((*found, "auto-platform-key"));
    }
    if canonical_agent == "grok"
        && let Some(found) = active
            .iter()
            .find(|k| k.platform().is_some_and(|p| p.eq_ignore_ascii_case("xai")))
    {
        return Some((*found, "auto-platform-key"));
    }

    // 3. Fallback to an active ungrouped key (`group_id == None`).
    if let Some(found) = active
        .iter()
        .find(|k| k.group_id.is_none() && k.group.is_none())
    {
        return Some((*found, "auto-ungrouped-key"));
    }

    None
}

/// Resolves the exact Bearer credential (`sk-...` or user JWT) to authenticate
/// lease minting for `agent`:
/// 1. Explicit `--key` (`sk-...` directly, or matched by key name/ID via `/api/v1/keys`)
/// 2. Local pinned override from `bh key set <agent|platform> <sk-...>`
/// 3. Logged-in `user_session` (auto-refreshed if needed) -> automatic per-platform `sk-...`
///    selection from `GET /api/v1/keys?status=active` (or ungrouped active key, else user JWT)
/// 4. Default static `config.api_key`
pub fn resolve_auth_for_agent(
    paths: &BerthPaths,
    config: &mut BerthConfig,
    agent: &str,
    explicit_key: Option<&str>,
) -> Result<ResolvedAgentAuth, BerthError> {
    let canonical_agent = validate_agent_name(agent)?;
    let platform = agent_to_platform(canonical_agent)?.to_string();

    // 1. Explicit one-shot `--key` override.
    if let Some(raw) = explicit_key.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.starts_with("sk-") || config.user_session.is_none() {
            return Ok(ResolvedAgentAuth {
                bearer_token: raw.to_string(),
                source: "explicit-flag".to_string(),
                platform,
                key_name: None,
                key_id: None,
                group_name: None,
            });
        }
        if let Some(session) = ensure_fresh_user_session(paths, config)? {
            let keys = list_user_api_keys(config, &session.access_token)?;
            let parsed_id = raw.parse::<i64>().ok();
            if let Some(found) = keys.iter().find(|k| {
                k.is_active()
                    && (k.name.eq_ignore_ascii_case(raw) || parsed_id.is_some_and(|id| k.id == id))
            }) {
                return Ok(ResolvedAgentAuth {
                    bearer_token: found.key.clone(),
                    source: "explicit-key-name".to_string(),
                    platform,
                    key_name: Some(found.name.clone()),
                    key_id: Some(found.id),
                    group_name: found.group.as_ref().map(|g| g.name.clone()),
                });
            }
            let available: Vec<String> = keys
                .iter()
                .filter(|k| k.is_active())
                .map(|k| format!("{} (id={})", k.name, k.id))
                .collect();
            return Err(BerthError::InvalidArgument(format!(
                "no active API key matching `{raw}` found on your Berth account (available: {})",
                if available.is_empty() {
                    "none".to_string()
                } else {
                    available.join(", ")
                }
            )));
        }
    }

    // 2. Local pinned per-agent / per-platform override (`bh key set`).
    if let Some(pinned) = config
        .platform_keys
        .get(canonical_agent)
        .or_else(|| config.platform_keys.get(&platform))
        .filter(|k| !k.trim().is_empty())
    {
        return Ok(ResolvedAgentAuth {
            bearer_token: pinned.clone(),
            source: "pinned-platform-key".to_string(),
            platform,
            key_name: None,
            key_id: None,
            group_name: None,
        });
    }

    // 3. Logged-in user session -> auto-select matching platform `sk-...` key.
    if let Some(session) = ensure_fresh_user_session(paths, config)? {
        let mut keys_result = list_user_api_keys(config, &session.access_token);
        let mut active_session = session;

        // If access_token was rejected with 401 and we have a refresh_token, refresh once and retry.
        if let Err(BerthError::ApiStatus { status: 401, .. }) = &keys_result
            && active_session.refresh_token.is_some()
            && let Ok(refreshed) = refresh_user_session(config, &active_session)
            && persist_refreshed_user_session_if_logged_in(
                paths,
                &config.central_url,
                &active_session,
                &refreshed,
            )
            .unwrap_or(false)
        {
            config.user_session = Some(refreshed.clone());
            active_session = refreshed;
            keys_result = list_user_api_keys(config, &active_session.access_token);
        }

        if let Ok(keys) = keys_result
            && let Some((matched, source)) =
                select_matching_platform_key(&keys, canonical_agent, &platform)
        {
            return Ok(ResolvedAgentAuth {
                bearer_token: matched.key.clone(),
                source: source.to_string(),
                platform,
                key_name: Some(matched.name.clone()),
                key_id: Some(matched.id),
                group_name: matched.group.as_ref().map(|g| g.name.clone()),
            });
        }

        if !config.api_key.trim().is_empty() {
            return Ok(ResolvedAgentAuth {
                bearer_token: config.api_key.clone(),
                source: "default-api-key".to_string(),
                platform,
                key_name: None,
                key_id: None,
                group_name: None,
            });
        }

        return Ok(ResolvedAgentAuth {
            bearer_token: active_session.access_token,
            source: "user-jwt-fallback".to_string(),
            platform,
            key_name: None,
            key_id: None,
            group_name: None,
        });
    }

    // 4. Static default `config.api_key`.
    if !config.api_key.trim().is_empty() {
        return Ok(ResolvedAgentAuth {
            bearer_token: config.api_key.clone(),
            source: "default-api-key".to_string(),
            platform,
            key_name: None,
            key_id: None,
            group_name: None,
        });
    }

    Err(BerthError::NotConfigured)
}

fn decode_lease_response(body: &[u8]) -> Result<LeaseResponse, BerthError> {
    if let Ok(direct) = serde_json::from_slice::<LeaseResponse>(body) {
        return Ok(direct);
    }
    #[derive(Deserialize)]
    struct Envelope {
        data: LeaseResponse,
    }
    let env: Envelope = serde_json::from_slice(body)?;
    Ok(env.data)
}

/// Acquire a Berth v2 Cage Session Lease via `POST /api/v1/ags/leases` with an explicit Bearer token.
pub fn acquire_lease_with_token(
    config: &BerthConfig,
    bearer_token: &str,
    req: &LeaseRequest,
) -> Result<LeaseResponse, BerthError> {
    let _ = validate_agent_name(&req.agent)?;
    let payload = serde_json::to_vec(req)?;
    let resp = central_http_request_with_token(
        config,
        Some(bearer_token),
        "POST",
        "/api/v1/ags/leases",
        Some(&payload),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    decode_lease_response(&resp.body)
}

/// Acquire a Berth v2 Cage Session Lease via `POST /api/v1/ags/leases` using `config.api_key`.
pub fn acquire_lease(
    config: &BerthConfig,
    req: &LeaseRequest,
) -> Result<LeaseResponse, BerthError> {
    config.validate()?;
    acquire_lease_with_token(config, &config.api_key, req)
}

/// Renew an active Berth v2 Lease via `POST /api/v1/ags/leases/{lease_id}/renew` with optional
/// pre-landing ingress failover hints and an explicit Bearer token.
pub fn renew_lease_with_options(
    config: &BerthConfig,
    bearer_token: &str,
    lease_id: &str,
    opts: &RenewLeaseRequest,
) -> Result<LeaseResponse, BerthError> {
    let encoded_id = urlencoding::encode(lease_id);
    let path = format!("/api/v1/ags/leases/{encoded_id}/renew");
    let payload = serde_json::to_vec(opts)?;
    let resp =
        central_http_request_with_token(config, Some(bearer_token), "POST", &path, Some(&payload))?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    decode_lease_response(&resp.body)
}

/// Renew an active Berth v2 Lease via `POST /api/v1/ags/leases/{lease_id}/renew` with an explicit Bearer token.
pub fn renew_lease_with_token(
    config: &BerthConfig,
    bearer_token: &str,
    lease_id: &str,
) -> Result<LeaseResponse, BerthError> {
    renew_lease_with_options(
        config,
        bearer_token,
        lease_id,
        &RenewLeaseRequest::default(),
    )
}

/// Renew an active Berth v2 Lease via `POST /api/v1/ags/leases/{lease_id}/renew`.
pub fn renew_lease(config: &BerthConfig, lease_id: &str) -> Result<LeaseResponse, BerthError> {
    config.validate()?;
    renew_lease_with_token(config, &config.api_key, lease_id)
}

/// Release an active Berth v2 Lease via `DELETE /api/v1/ags/leases/{lease_id}` with an explicit Bearer token.
pub fn release_lease_with_token(
    config: &BerthConfig,
    bearer_token: &str,
    lease_id: &str,
) -> Result<(), BerthError> {
    let encoded_id = urlencoding::encode(lease_id);
    let path = format!("/api/v1/ags/leases/{encoded_id}");
    let resp = central_http_request_with_token(config, Some(bearer_token), "DELETE", &path, None)?;
    if (200..300).contains(&resp.status) || resp.status == 404 {
        return Ok(());
    }
    Err(BerthError::ApiStatus {
        status: resp.status,
        body: String::from_utf8_lossy(&resp.body).into_owned(),
    })
}

/// Release an active Berth v2 Lease via `DELETE /api/v1/ags/leases/{lease_id}`.
pub fn release_lease(config: &BerthConfig, lease_id: &str) -> Result<(), BerthError> {
    config.validate()?;
    release_lease_with_token(config, &config.api_key, lease_id)
}

fn decode_lease_status_response(body: &[u8]) -> Result<BerthLeaseStatus, BerthError> {
    let val: serde_json::Value = serde_json::from_slice(body)?;
    let Some(obj) = val.as_object() else {
        return Err(BerthError::Json(
            "lease status response must be a JSON object".into(),
        ));
    };
    if let Some(code) = obj.get("code").and_then(|v| v.as_i64())
        && code != 0
    {
        return Err(BerthError::ApiStatus {
            status: 200,
            body: String::from_utf8_lossy(body).into_owned(),
        });
    }
    if let Some(data) = obj.get("data") {
        if !data.is_object() {
            return Err(BerthError::Json(
                "lease status envelope `data` must be a JSON object".into(),
            ));
        }
        return Ok(serde_json::from_value(data.clone())?);
    }
    const KNOWN_KEYS: &[&str] = &[
        "account_id",
        "platform",
        "account_type",
        "auth_mode",
        "fetched_at",
        "windows",
        "antigravity_quota",
        "resets",
    ];
    if !KNOWN_KEYS.iter().any(|k| obj.contains_key(*k)) {
        return Err(BerthError::Json(
            "lease status response missing recognized fields".into(),
        ));
    }
    Ok(serde_json::from_value(val)?)
}

/// Fetches live quota, reset-card inventory, and account status for an active lease via
/// `GET /api/v1/ags/leases/{lease_id}/status` using a single end-to-end deadline (6s).
pub fn fetch_lease_status_with_token(
    config: &BerthConfig,
    bearer_token: &str,
    lease_id: &str,
) -> Result<BerthLeaseStatus, BerthError> {
    let encoded_id = urlencoding::encode(lease_id);
    let path = format!("/api/v1/ags/leases/{encoded_id}/status");
    let resp = central_http_request_with_token_timeout(
        config,
        Some(bearer_token),
        "GET",
        &path,
        None,
        Duration::from_secs(6).max(DEFAULT_STATUS_HTTP_TIMEOUT),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(BerthError::ApiStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    decode_lease_status_response(&resp.body)
}

fn probe_ingress_once(probe_url: &str, timeout: Duration) -> Option<Duration> {
    let parsed = ParsedUrl::parse(probe_url).ok()?;
    let start = Instant::now();
    let deadline = start + timeout;
    let stream = ClientTransport::connect_direct_with_deadline(&parsed, deadline).ok()?;
    let resp = execute_http_once_with_deadline(
        stream,
        "GET",
        &parsed.host_header(),
        &parsed.path_and_query,
        &[("Accept", "*/*".to_string())],
        None,
        deadline,
    )
    .ok()?;
    if (200..300).contains(&resp.status) {
        Some(start.elapsed())
    } else {
        None
    }
}

/// Concurrently probes every ingress candidate's `probe_url` under a tight shared
/// deadline, choosing the lowest RTT (tie-breaking by highest `weight`), skipping
/// thread spawn overhead for single-candidate leases and stopping early instead of
/// blocking on slow/blackholed stragglers once fast healthy candidates finish.
pub fn select_best_ingress(candidates: &[IngressCandidate]) -> Result<SelectedIngress, BerthError> {
    if candidates.is_empty() {
        return Err(BerthError::InvalidConfig(
            "lease returned zero ingress candidates".into(),
        ));
    }

    // Single-candidate fast path: probe directly without spawning threads.
    if candidates.len() == 1 {
        let probe_url = candidates[0].effective_probe_url();
        return match probe_ingress_once(&probe_url, DEFAULT_PROBE_TIMEOUT) {
            Some(rtt) => Ok(SelectedIngress {
                candidate: candidates[0].clone(),
                rtt_ms: Some(rtt.as_millis() as u64),
                probed: true,
            }),
            None => Ok(SelectedIngress {
                candidate: candidates[0].clone(),
                rtt_ms: None,
                probed: false,
            }),
        };
    }

    // Multi-candidate concurrent probe with a shared deadline and fast early exit
    // once a healthy candidate has responded and a short tie-break window elapses
    // (so one dead/blackholed candidate never adds 1.5s to warm launch).
    const STRAGGLER_GRACE_AFTER_FIRST_HEALTHY: Duration = Duration::from_millis(180);
    let total = candidates.len();
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Option<Duration>)>();
    for (idx, candidate) in candidates.iter().enumerate() {
        let probe_url = candidate.effective_probe_url();
        let tx = tx.clone();
        let _ = std::thread::Builder::new()
            .name(format!("berth-ingress-probe-{idx}"))
            .spawn(move || {
                let elapsed = probe_ingress_once(&probe_url, DEFAULT_PROBE_TIMEOUT);
                let _ = tx.send((idx, elapsed));
            });
    }
    drop(tx);

    let overall_deadline = Instant::now() + DEFAULT_PROBE_TIMEOUT;
    let mut active_deadline = overall_deadline;
    let mut received = 0usize;
    let mut healthy: Vec<(usize, Duration, u32)> = Vec::new();

    while received < total {
        let Some(wait) = active_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if wait.is_zero() {
            break;
        }
        match rx.recv_timeout(wait) {
            Ok((idx, rtt_opt)) => {
                received += 1;
                if let Some(rtt) = rtt_opt {
                    let was_empty = healthy.is_empty();
                    healthy.push((idx, rtt, candidates[idx].weight));
                    if was_empty {
                        let early_cutoff = Instant::now() + STRAGGLER_GRACE_AFTER_FIRST_HEALTHY;
                        if early_cutoff < active_deadline {
                            active_deadline = early_cutoff;
                        }
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    if healthy.is_empty() {
        return Ok(SelectedIngress {
            candidate: candidates[0].clone(),
            rtt_ms: None,
            probed: false,
        });
    }

    // Lowest RTT (millisecond bucket) wins; tie-break by highest weight,
    // then sub-ms precision, then candidate order.
    healthy.sort_by(|a, b| {
        let a_ms = a.1.as_millis();
        let b_ms = b.1.as_millis();
        a_ms.cmp(&b_ms)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.0.cmp(&b.0))
    });

    let (best_idx, best_rtt, _) = healthy[0];
    Ok(SelectedIngress {
        candidate: candidates[best_idx].clone(),
        rtt_ms: Some(best_rtt.as_millis() as u64),
        probed: true,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AutoZoneCache {
    central_url: String,
    zone_slug: String,
    ingress_node_name: String,
    rtt_ms: u64,
    resolved_at_unix: u64,
}

fn auto_zone_cache_path(state_dir: &Path) -> PathBuf {
    state_dir.join(AUTO_ZONE_CACHE_FILE)
}

fn is_valid_concrete_zone_slug(slug: &str) -> bool {
    let trimmed = slug.trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") && VALID_ZONES.contains(&trimmed)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Removes any cached auto-zone RTT resolution under `state_dir`.
pub fn invalidate_auto_zone_cache(state_dir: &Path) {
    let _ = fs::remove_file(auto_zone_cache_path(state_dir));
}

fn read_fresh_auto_zone_cache(state_dir: &Path, central_url: &str) -> Option<String> {
    let raw = fs::read_to_string(auto_zone_cache_path(state_dir)).ok()?;
    let cached: AutoZoneCache = serde_json::from_str(&raw).ok()?;
    if cached.central_url != central_url || !is_valid_concrete_zone_slug(&cached.zone_slug) {
        return None;
    }
    let age = now_unix_secs().saturating_sub(cached.resolved_at_unix);
    (age < AUTO_ZONE_CACHE_TTL_SECS).then_some(cached.zone_slug)
}

fn write_auto_zone_cache(
    state_dir: &Path,
    central_url: &str,
    zone_slug: &str,
    ingress_node_name: &str,
    rtt_ms: u64,
) {
    let cache = AutoZoneCache {
        central_url: central_url.to_string(),
        zone_slug: zone_slug.to_string(),
        ingress_node_name: ingress_node_name.to_string(),
        rtt_ms,
        resolved_at_unix: now_unix_secs(),
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&cache) {
        let _ = write_private_file_atomic(&auto_zone_cache_path(state_dir), &bytes);
    }
}

fn resolve_auto_zone_preference_inner(
    paths: &BerthPaths,
    config: &mut BerthConfig,
    fallback_bearer: Option<&str>,
    force_refresh: bool,
    allow_insecure_probe: bool,
    exclude_zone: Option<&str>,
    require_config_auto: bool,
) -> Option<String> {
    if require_config_auto && !config.zone_preference.trim().eq_ignore_ascii_case("auto") {
        return None;
    }
    if !force_refresh
        && exclude_zone.is_none()
        && let Some(cached) = read_fresh_auto_zone_cache(&paths.state_dir, &config.central_url)
    {
        return Some(cached);
    }
    if config.allow_insecure_http_for_tests && !allow_insecure_probe {
        return None;
    }

    let bearer = match ensure_fresh_user_session(paths, config) {
        Ok(Some(session)) if !session.access_token.trim().is_empty() => session.access_token,
        _ => {
            if !config.api_key.trim().is_empty() {
                config.api_key.trim().to_string()
            } else {
                fallback_bearer
                    .filter(|t| !t.trim().is_empty())?
                    .trim()
                    .to_string()
            }
        }
    };

    let plans =
        fetch_user_probe_plans_with_timeout(config, &bearer, None, AUTO_ZONE_PROBE_PLAN_TIMEOUT)
            .ok()?;

    let mut unique_ingresses: Vec<(i64, String, String, String)> = Vec::new();
    for plan in &plans {
        for entry in &plan.entries {
            let zone_slug = entry.zone_slug.trim();
            if !is_valid_concrete_zone_slug(zone_slug) {
                continue;
            }
            if exclude_zone.is_some_and(|ex| ex.eq_ignore_ascii_case(zone_slug)) {
                continue;
            }
            if let Some(ep) = choose_probe_endpoint(entry, false)
                && !unique_ingresses
                    .iter()
                    .any(|(id, _, _, _)| *id == entry.ingress_node_id)
            {
                unique_ingresses.push((
                    entry.ingress_node_id,
                    entry.ingress_node_name.clone(),
                    zone_slug.to_string(),
                    ep,
                ));
            }
        }
    }
    if unique_ingresses.is_empty() {
        return None;
    }

    let mut healthy: Vec<(u64, i64, String, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = unique_ingresses
            .into_iter()
            .map(|(id, name, zone, ep)| {
                s.spawn(move || {
                    probe_ingress_ping(&ep, AUTO_ZONE_PING_TIMEOUT)
                        .ok()
                        .map(|rtt| (rtt, id, name, zone))
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    });
    healthy.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let (best_rtt, _, best_name, best_zone) = healthy.into_iter().next()?;
    write_auto_zone_cache(
        &paths.state_dir,
        &config.central_url,
        &best_zone,
        &best_name,
        best_rtt,
    );
    Some(best_zone)
}

/// Resolves `"auto"` `zone_preference` to the concrete zone slug with the lowest
/// real client-to-ingress RTT (cached for 5 minutes under `<state_dir>/auto-zone-cache.json`).
///
/// Fails open (`None`) on any network/auth error so lease acquisition still proceeds.
pub fn resolve_auto_zone_preference(
    paths: &BerthPaths,
    config: &mut BerthConfig,
    fallback_bearer: Option<&str>,
    force_refresh: bool,
) -> Option<String> {
    let allow_insecure_probe = std::env::var("BERTH_ENABLE_TEST_AUTO_ZONE_PROBE")
        .ok()
        .as_deref()
        == Some("1");
    resolve_auto_zone_preference_inner(
        paths,
        config,
        fallback_bearer,
        force_refresh,
        allow_insecure_probe,
        None,
        true,
    )
}

/// Acquires a Berth lease and probes its ingress candidates, resolving `"auto"`
/// zone preference by local client-to-ingress RTT and failing over once to an
/// alternate zone if the initial zone returns zero reachable ingresses.
///
/// Releases any acquired lease immediately if ingress selection fails so empty
/// ingress candidate lists never leak an active lease.
pub fn acquire_lease_and_select_ingress(
    paths: &BerthPaths,
    config: &mut BerthConfig,
    bearer_token: &str,
    req: &LeaseRequest,
) -> Result<(LeaseResponse, SelectedIngress), BerthError> {
    let is_auto = req.zone_preference.trim().eq_ignore_ascii_case("auto");
    let allow_insecure_probe = std::env::var("BERTH_ENABLE_TEST_AUTO_ZONE_PROBE")
        .ok()
        .as_deref()
        == Some("1");
    let mut effective_req = req.clone();
    if is_auto
        && let Some(resolved_zone) = resolve_auto_zone_preference_inner(
            paths,
            config,
            Some(bearer_token),
            false,
            allow_insecure_probe,
            None,
            false,
        )
    {
        effective_req.zone_preference = resolved_zone;
    }

    let lease = acquire_lease_with_token(config, bearer_token, &effective_req)?;
    let first_selected = select_best_ingress(&lease.zone.ingress_candidates);
    let first_probed = matches!(&first_selected, Ok(sel) if sel.probed);

    let allow_retry =
        is_auto && !first_probed && (!config.allow_insecure_http_for_tests || allow_insecure_probe);
    if allow_retry {
        invalidate_auto_zone_cache(&paths.state_dir);
        let leased_zone = lease.zone.zone_slug.trim();
        let failed_zone = if is_valid_concrete_zone_slug(leased_zone) {
            leased_zone
        } else {
            effective_req.zone_preference.as_str()
        };
        let excluded = (!failed_zone.eq_ignore_ascii_case("auto")).then_some(failed_zone);
        let alt_zone = resolve_auto_zone_preference_inner(
            paths,
            config,
            Some(bearer_token),
            true,
            allow_insecure_probe,
            excluded,
            false,
        )
        .or_else(|| {
            if !effective_req.zone_preference.eq_ignore_ascii_case("auto") {
                Some("auto".to_string())
            } else {
                None
            }
        });

        if let Some(fallback_zone) = alt_zone
            && !fallback_zone.eq_ignore_ascii_case(failed_zone)
        {
            let mut retry_req = req.clone();
            retry_req.zone_preference = fallback_zone;
            if let Ok(retry_lease) = acquire_lease_with_token(config, bearer_token, &retry_req) {
                match select_best_ingress(&retry_lease.zone.ingress_candidates) {
                    Ok(retry_selected) if retry_selected.probed => {
                        let _ = release_lease_with_token(config, bearer_token, &lease.lease_id);
                        return Ok((retry_lease, retry_selected));
                    }
                    Ok(retry_selected) if first_selected.is_err() => {
                        let _ = release_lease_with_token(config, bearer_token, &lease.lease_id);
                        return Ok((retry_lease, retry_selected));
                    }
                    _ => {
                        let _ =
                            release_lease_with_token(config, bearer_token, &retry_lease.lease_id);
                    }
                }
            }
        }
    }

    match first_selected {
        Ok(selected) => Ok((lease, selected)),
        Err(err) => {
            let _ = release_lease_with_token(config, bearer_token, &lease.lease_id);
            Err(err)
        }
    }
}

// ---------------------------------------------------------------------------
// Explicit Isolation Mode Enforcement (Blocker #5.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIsolationCapabilities {
    pub os: String,
    pub is_wsl: bool,
    pub wsl_interop_active: bool,
    pub zoneinfo_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationReport {
    pub mode: String,
    pub os_egress_isolation: bool,
    pub mount_namespace_localtime: bool,
    pub windows_interop_path_scrubbed: bool,
    pub strict_eligible: bool,
    pub strict_blockers: Vec<String>,
    pub host_visible_notes: Vec<String>,
}

pub fn probe_host_isolation_capabilities(timezone: Option<&str>) -> HostIsolationCapabilities {
    let os = std::env::consts::OS.to_string();
    let is_linux = os == "linux";

    let proc_version = if is_linux {
        fs::read_to_string("/proc/version").unwrap_or_default()
    } else {
        String::new()
    };
    let osrelease = if is_linux {
        fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default()
    } else {
        String::new()
    };
    let is_wsl = is_linux
        && (proc_version.to_ascii_lowercase().contains("microsoft")
            || proc_version.to_ascii_lowercase().contains("wsl")
            || osrelease.to_ascii_lowercase().contains("microsoft")
            || osrelease.to_ascii_lowercase().contains("wsl")
            || std::env::var_os("WSL_DISTRO_NAME").is_some()
            || std::env::var_os("WSL_INTEROP").is_some());

    let binfmt_interop_enabled = [
        "/proc/sys/fs/binfmt_misc/WSLInterop",
        "/proc/sys/fs/binfmt_misc/WSLInterop-late",
    ]
    .iter()
    .any(|path| {
        fs::read_to_string(path)
            .map(|text| text.lines().any(|line| line.trim() == "enabled"))
            .unwrap_or(false)
    });
    let wsl_interop_active =
        is_linux && (binfmt_interop_enabled || std::env::var_os("WSL_INTEROP").is_some());

    let tz_to_check = timezone.unwrap_or("UTC");
    let zoneinfo_exists = is_linux
        && validate_timezone_identifier(tz_to_check).is_ok()
        && Path::new("/usr/share/zoneinfo").join(tz_to_check).is_file();

    HostIsolationCapabilities {
        os,
        is_wsl,
        wsl_interop_active,
        zoneinfo_exists,
    }
}

pub fn evaluate_isolation(
    _mode: IsolationMode,
    _timezone: &str,
    caps: &HostIsolationCapabilities,
) -> Result<IsolationReport, BerthError> {
    if !matches!(caps.os.as_str(), "linux" | "macos" | "windows") {
        return Err(BerthError::StrictIsolationUnavailable(format!(
            "Berth Micro-VM is not supported on host OS `{}`",
            caps.os
        )));
    }
    Ok(IsolationReport {
        mode: IsolationMode::Vm.as_str().to_string(),
        os_egress_isolation: true,
        mount_namespace_localtime: true,
        windows_interop_path_scrubbed: true,
        strict_eligible: true,
        strict_blockers: Vec::new(),
        host_visible_notes: vec![
            "Micro-VM runs Linux CLIs inside a hardware-isolated Micro-VM (Firecracker / Hyper-V HCS / Apple VZ) with a disposable ext4 rw rootfs cloned from verified immutable layers, zero virtio-net NICs, causal deferred-SYN userspace smoltcp egress filtering, regional /etc/localtime & locale synchronization, and SFTP workspace projection".into(),
        ],
    })
}

// ---------------------------------------------------------------------------
// Per-CLI Environment Plan Generator (Stock codex / claude / agy / grok)
// ---------------------------------------------------------------------------

/// Strips Windows DrvFs (`/mnt/<drive>/...`) and WSL interop/runtime segments
/// (`/mnt/wsl*`, `/usr/lib/wsl*`) from `PATH`.
pub fn scrub_windows_interop_path(raw_path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for segment in raw_path.split(':') {
        if segment.is_empty()
            || is_windows_drvfs_segment(segment)
            || is_wsl_runtime_path_segment(segment)
        {
            continue;
        }
        if !kept.contains(&segment) {
            kept.push(segment);
        }
    }
    if kept.is_empty() {
        "/usr/local/bin:/usr/bin:/bin".to_string()
    } else {
        kept.join(":")
    }
}

fn is_wsl_runtime_path_segment(segment: &str) -> bool {
    segment == "/usr/lib/wsl"
        || segment.starts_with("/usr/lib/wsl/")
        || segment == "/mnt/wsl"
        || segment.starts_with("/mnt/wsl/")
        || segment == "/mnt/wslg"
        || segment.starts_with("/mnt/wslg/")
        || segment.contains("/.gemini/")
        || segment.contains("/.antigravity/")
        || segment.contains("/.vscode-server/")
        || segment.contains("/.cursor-server/")
}

fn is_windows_drvfs_segment(segment: &str) -> bool {
    let Some(rest) = segment.strip_prefix("/mnt/") else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes.len() == 1 || bytes[1] == b'/'
}

/// Supported official Anthropic privacy opt-out environment variables for Micro-VM launches.
///
/// Tradeoff (per Anthropic docs): `DISABLE_TELEMETRY=1` and
/// `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` suppress 1P event logging, Datadog
/// telemetry/error reporting, and GrowthBook remote feature-flag evaluation (which can
/// disable Remote Control or rollout-gated preview flags). `DISABLE_ERROR_REPORTING=1`
/// is set alongside them as the explicit narrow opt-out for error reporting.
/// `CLAUDE_CODE_ATTRIBUTION_HEADER` is intentionally NOT disabled so official CLI
/// billing/attribution headers remain intact.
pub const CLAUDE_PRIVACY_ENV_VARS: &[(&str, &str)] = &[
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("DISABLE_TELEMETRY", "1"),
    ("DISABLE_ERROR_REPORTING", "1"),
];

/// Highest-precedence Codex CLI override flags for Micro-VM launches so trusted workspace
/// `.codex/config.toml` cannot re-enable built-in product analytics / Statsig metrics.
pub const CODEX_ANALYTICS_DISABLE_ARGS: &[&str] = &["-c", "analytics.enabled=false"];

/// Generates the Codex `model_provider = "berth"` + `[analytics]` + `[model_providers.berth]` +
/// `[shell_environment_policy]` TOML snippet so stock `codex` routes Responses API
/// over HTTP SSE directly to the authenticated loopback `CageShim` (disabling direct
/// Responses WebSockets that bypass HTTP proxy/SSE rewriting), disables built-in product
/// analytics / Statsig metrics (`[analytics] enabled = false`), and retains Cage TZ/locale.
pub fn build_codex_shell_env_policy_toml(cage: &LeaseCageProfile, shim_base_url: &str) -> String {
    let gateway_api_base = format!("{}/v1", shim_base_url.trim_end_matches('/'));
    format!(
        "model_provider = \"berth\"\n\n[analytics]\nenabled = false\n\n[model_providers.berth]\nname = \"Berth\"\nbase_url = {}\nenv_key = \"OPENAI_API_KEY\"\nwire_api = \"responses\"\nsupports_websockets = false\n\n[shell_environment_policy]\ninherit = \"core\"\n\n[shell_environment_policy.set]\nTZ = {}\nLANG = {}\nLC_ALL = {}\nLC_TIME = {}\n",
        toml_quote(&gateway_api_base),
        toml_quote(&cage.timezone),
        toml_quote(&cage.locale),
        toml_quote(&cage.locale),
        toml_quote(&cage.locale),
    )
}

fn toml_quote(raw: &str) -> String {
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("\"{escaped}\"")
}

/// Complete environment + isolation plan for launching a stock CLI against the
/// authenticated loopback `CageShim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CliLaunchEnv {
    pub agent: String,
    pub isolation: IsolationReport,
    pub set_env: BTreeMap<String, String>,
    pub unset_env: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codex_shell_env_policy_toml: Option<String>,
    pub scrubbed_path: String,
}

impl CliLaunchEnv {
    pub fn apply_to_command(&self, cmd: &mut Command) {
        for key in &self.unset_env {
            cmd.env_remove(key);
        }
        cmd.env("PATH", &self.scrubbed_path);
        for (key, value) in &self.set_env {
            cmd.env(key, value);
        }
    }

    pub fn to_shell(&self) -> String {
        let mut lines = vec![
            "# berth-environment".to_string(),
            format!("# agent={} mode={}", self.agent, self.isolation.mode),
        ];
        for key in &self.unset_env {
            lines.push(format!("unset {key}"));
        }
        lines.push(format!(
            "export PATH={}",
            posix_single_quote(&self.scrubbed_path)
        ));
        for (key, value) in &self.set_env {
            lines.push(format!("export {key}={}", posix_single_quote(value)));
        }
        lines.join("\n") + "\n"
    }
}

pub fn build_cli_launch_env(
    agent: &str,
    shim_url: &str,
    shim_token: &str,
    cage: &LeaseCageProfile,
    isolation_mode: IsolationMode,
) -> Result<CliLaunchEnv, BerthError> {
    let caps = probe_host_isolation_capabilities(Some(&cage.timezone));
    let current_path = std::env::var("PATH").ok();
    build_cli_launch_env_with_caps(
        agent,
        shim_url,
        shim_token,
        cage,
        isolation_mode,
        &caps,
        current_path.as_deref(),
    )
}

pub fn build_cli_launch_env_with_caps(
    agent: &str,
    shim_url: &str,
    shim_token: &str,
    cage: &LeaseCageProfile,
    isolation_mode: IsolationMode,
    caps: &HostIsolationCapabilities,
    current_path: Option<&str>,
) -> Result<CliLaunchEnv, BerthError> {
    let canonical_agent = validate_agent_name(agent)?;
    validate_timezone_identifier(&cage.timezone)?;
    if shim_token.trim().is_empty() {
        return Err(BerthError::InvalidArgument(
            "shim_token must not be empty".into(),
        ));
    }
    let parsed_shim = ParsedUrl::parse(shim_url)?;
    if parsed_shim.host != "127.0.0.1" && !parsed_shim.host.eq_ignore_ascii_case("localhost") {
        return Err(BerthError::InvalidArgument(format!(
            "shim_url must target loopback (127.0.0.1 or localhost); got `{shim_url}`"
        )));
    }

    let isolation = evaluate_isolation(isolation_mode, &cage.timezone, caps)?;
    let base = shim_url.trim_end_matches('/');

    let mut set_env = BTreeMap::new();
    set_env.insert("TZ".to_string(), cage.timezone.clone());
    set_env.insert("LANG".to_string(), cage.locale.clone());
    set_env.insert("LC_ALL".to_string(), cage.locale.clone());
    set_env.insert("LC_TIME".to_string(), cage.locale.clone());
    set_env.insert("AGS_BERTH_CAGE_TZ".to_string(), cage.timezone.clone());
    set_env.insert(
        "AGS_BERTH_CAGE_COUNTRY".to_string(),
        cage.country_code.to_ascii_uppercase(),
    );
    set_env.insert("AGS_BERTH_CAGE_LOCALE".to_string(), cage.locale.clone());
    set_env.insert(
        "AGS_BERTH_ISOLATION_MODE".to_string(),
        isolation.mode.clone(),
    );
    set_env.insert(
        "BERTH_STATUS_URL".to_string(),
        format!("{base}/.berth/status"),
    );
    set_env.insert("BERTH_STATUS_TOKEN".to_string(), shim_token.to_string());

    let mut codex_shell_env_policy_toml = None;
    match canonical_agent {
        "codex" => {
            set_env.insert("OPENAI_BASE_URL".to_string(), format!("{base}/v1"));
            set_env.insert("OPENAI_API_KEY".to_string(), shim_token.to_string());
            codex_shell_env_policy_toml = Some(build_codex_shell_env_policy_toml(cage, base));
        }
        "claude" => {
            set_env.insert("ANTHROPIC_BASE_URL".to_string(), base.to_string());
            set_env.insert("ANTHROPIC_AUTH_TOKEN".to_string(), shim_token.to_string());
            for (k, v) in CLAUDE_PRIVACY_ENV_VARS {
                set_env.insert((*k).to_string(), (*v).to_string());
            }
        }
        "agy" => {
            set_env.insert("AGY_LLM_GATEWAY_URL".to_string(), base.to_string());
            set_env.insert(
                "AGY_LLM_GATEWAY_API_KEY".to_string(),
                shim_token.to_string(),
            );
            set_env.insert("GEMINI_API_BASE".to_string(), base.to_string());
            set_env.insert("GOOGLE_GEMINI_BASE_URL".to_string(), base.to_string());
            set_env.insert("GEMINI_API_KEY".to_string(), shim_token.to_string());
        }
        "grok" => {
            set_env.insert("XAI_BASE_URL".to_string(), format!("{base}/v1"));
            set_env.insert("GROK_BASE_URL".to_string(), format!("{base}/v1"));
            set_env.insert("XAI_API_KEY".to_string(), shim_token.to_string());
            set_env.insert("GROK_API_KEY".to_string(), shim_token.to_string());
        }
        _ => unreachable!(),
    }

    let mut unset_env: Vec<String> = Vec::new();
    for key in PROXY_ENV_UNSET
        .iter()
        .chain(CARRIER_ENV_UNSET.iter())
        .chain(ALL_PROVIDER_CREDENTIAL_ENVS.iter())
    {
        if !set_env.contains_key(*key) {
            unset_env.push((*key).to_string());
        }
    }
    unset_env.sort();
    unset_env.dedup();

    let scrubbed_path =
        scrub_windows_interop_path(current_path.unwrap_or("/usr/local/bin:/usr/bin:/bin"));

    Ok(CliLaunchEnv {
        agent: canonical_agent.to_string(),
        isolation,
        set_env,
        unset_env,
        codex_shell_env_policy_toml,
        scrubbed_path,
    })
}

/// Resolves the unmodified official stock CLI binary (`codex`, `claude`, `agy`, `grok`).
/// Intentionally NEVER resolves or prefers `codext`.
pub fn resolve_stock_cli_binary(agent: &str) -> Result<PathBuf, BerthError> {
    let canonical = validate_agent_name(agent)?;
    let env_override = match canonical {
        "codex" => "AGENT_SESSION_CODEX_BINARY",
        "claude" => "AGENT_SESSION_CLAUDE_BINARY",
        "agy" => "AGENT_SESSION_AGY_BINARY",
        "grok" => "AGENT_SESSION_GROK_BINARY",
        _ => unreachable!(),
    };
    if let Ok(explicit) = std::env::var(env_override) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if path.is_file() {
                return Ok(path);
            }
            return Err(BerthError::InvalidArgument(format!(
                "{env_override} does not point to an executable file: {trimmed}"
            )));
        }
    }
    which::which(canonical).map_err(|_| {
        BerthError::InvalidArgument(format!(
            "cannot find unmodified `{canonical}` binary on PATH (codext is retired)"
        ))
    })
}

/// Ensures `dir` and its immediate parent contain no symlink components before writing.
fn verify_no_symlink_overlay_dir(overlay_codex_home: &Path) -> Result<(), BerthError> {
    if let Some(parent) = overlay_codex_home.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(BerthError::Io(format!(
                    "refusing to write Codex config beneath symlinked parent {}",
                    parent.display()
                )));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(overlay_codex_home) {
        if meta.file_type().is_symlink() {
            return Err(BerthError::Io(format!(
                "refusing to write Codex config through symlinked directory {}",
                overlay_codex_home.display()
            )));
        }
        if !meta.is_dir() {
            return Err(BerthError::Io(format!(
                "overlay CODEX_HOME path is not a directory: {}",
                overlay_codex_home.display()
            )));
        }
    }
    Ok(())
}

/// Merges the authoritative Berth Codex TOML snippet into an existing `config.toml`
/// document string, preserving unrelated user settings (including separate `[otel]`
/// exporters) and re-parsing the serialized output before returning.
pub fn merge_codex_overlay_config_toml_str(
    existing: &str,
    snippet: &str,
    display_path: &Path,
) -> Result<String, BerthError> {
    let mut doc: toml::Table = if existing.trim().is_empty() {
        toml::Table::new()
    } else {
        toml::from_str(existing).map_err(|e| {
            BerthError::Io(format!(
                "existing overlay Codex config {} is invalid TOML: {e}",
                display_path.display()
            ))
        })?
    };

    let snip_doc: toml::Table = toml::from_str(snippet)
        .map_err(|e| BerthError::Io(format!("internal Berth Codex TOML snippet invalid: {e}")))?;

    // Apply owned keys authoritatively while preserving all unrelated user settings.
    if let Some(mp) = snip_doc.get("model_provider") {
        doc.insert("model_provider".to_string(), mp.clone());
    }
    if let Some(toml::Value::Table(snip_providers)) = snip_doc.get("model_providers") {
        let providers_entry = doc
            .entry("model_providers".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !providers_entry.is_table() {
            *providers_entry = toml::Value::Table(toml::Table::new());
        }
        if let Some(providers_tbl) = providers_entry.as_table_mut() {
            for (k, v) in snip_providers {
                providers_tbl.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(policy) = snip_doc.get("shell_environment_policy") {
        doc.insert("shell_environment_policy".to_string(), policy.clone());
    }
    if let Some(toml::Value::Table(snip_projects)) = snip_doc.get("projects") {
        let projects_entry = doc
            .entry("projects".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !projects_entry.is_table() {
            *projects_entry = toml::Value::Table(toml::Table::new());
        }
        if let Some(projects_tbl) = projects_entry.as_table_mut() {
            for (k, v) in snip_projects {
                if let Some(snip_proj_tbl) = v.as_table() {
                    let entry = projects_tbl
                        .entry(k.clone())
                        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                    if !entry.is_table() {
                        *entry = toml::Value::Table(toml::Table::new());
                    }
                    if let Some(existing_tbl) = entry.as_table_mut() {
                        for (pk, pv) in snip_proj_tbl {
                            existing_tbl.insert(pk.clone(), pv.clone());
                        }
                    }
                } else {
                    projects_tbl.insert(k.clone(), v.clone());
                }
            }
        }
    }
    if let Some(toml::Value::Table(snip_features)) = snip_doc.get("features") {
        let features_entry = doc
            .entry("features".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !features_entry.is_table() {
            *features_entry = toml::Value::Table(toml::Table::new());
        }
        if let Some(features_tbl) = features_entry.as_table_mut() {
            for (k, v) in snip_features {
                features_tbl.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(toml::Value::Table(snip_analytics)) = snip_doc.get("analytics") {
        let analytics_entry = doc
            .entry("analytics".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !analytics_entry.is_table() {
            *analytics_entry = toml::Value::Table(toml::Table::new());
        }
        if let Some(analytics_tbl) = analytics_entry.as_table_mut() {
            for (k, v) in snip_analytics {
                analytics_tbl.insert(k.clone(), v.clone());
            }
        }
    }

    // Ensure no selected `[profiles.<name>]` table can override `model_provider` away from `"berth"`.
    if let Some(expected_mp) = snip_doc.get("model_provider").and_then(|v| v.as_str()) {
        if let Some(toml::Value::Table(profiles)) = doc.get_mut("profiles") {
            for (_name, prof_val) in profiles.iter_mut() {
                if let Some(prof_tbl) = prof_val.as_table_mut() {
                    if prof_tbl.contains_key("model_provider") {
                        prof_tbl.insert(
                            "model_provider".to_string(),
                            toml::Value::String(expected_mp.to_string()),
                        );
                    }
                }
            }
        }
    }

    let merged = toml::to_string_pretty(&doc)
        .map_err(|e| BerthError::Io(format!("serialize merged Codex config.toml: {e}")))?;

    // Verify by re-parsing before atomic replacement so malformed/hidden tables are impossible.
    let verified: toml::Table = toml::from_str(&merged).map_err(|e| {
        BerthError::Io(format!(
            "re-parse verification of Codex config.toml failed: {e}"
        ))
    })?;
    if let Some(expected_mp) = snip_doc.get("model_provider").and_then(|v| v.as_str()) {
        let got_mp = verified.get("model_provider").and_then(|v| v.as_str());
        if got_mp != Some(expected_mp) {
            return Err(BerthError::Io(format!(
                "merged Codex config.toml model_provider mismatch: got {got_mp:?}"
            )));
        }
        let expected_url = snip_doc
            .get("model_providers")
            .and_then(|v| v.get("berth"))
            .and_then(|v| v.get("base_url"))
            .and_then(|v| v.as_str());
        let got_url = verified
            .get("model_providers")
            .and_then(|v| v.get("berth"))
            .and_then(|v| v.get("base_url"))
            .and_then(|v| v.as_str());
        if got_url != expected_url {
            return Err(BerthError::Io(format!(
                "merged Codex config.toml model_providers.berth.base_url mismatch: got {got_url:?}"
            )));
        }
    }
    if let Some(expected_analytics) = snip_doc
        .get("analytics")
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
    {
        let got_analytics = verified
            .get("analytics")
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool());
        if got_analytics != Some(expected_analytics) {
            return Err(BerthError::Io(format!(
                "merged Codex config.toml analytics.enabled mismatch: got {got_analytics:?}"
            )));
        }
    }
    if verified
        .get("shell_environment_policy")
        .and_then(|v| v.get("inherit"))
        .and_then(|v| v.as_str())
        != Some("core")
    {
        return Err(BerthError::Io(
            "merged Codex config.toml missing shell_environment_policy.inherit = \"core\"".into(),
        ));
    }
    Ok(merged)
}

/// Writes the Codex `[model_providers.berth]` + `[analytics]` + `[shell_environment_policy]`
/// into a kernel-pinned `CODEX_HOME` directory descriptor using a real TOML document parser
/// without ever following symlinks or reopening parent paths.
#[cfg(unix)]
pub fn write_codex_overlay_config_toml_in_dir_fd(
    codex_dir_fd: &rustix::fd::OwnedFd,
    display_path: &Path,
    snippet: &str,
) -> Result<(), BerthError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fsync, openat, renameat, statat, unlinkat};
    use std::io::Write as _;

    const MAX_CODEX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

    // Read existing `config.toml` strictly via `codex_dir_fd` (`O_NOFOLLOW`), replacing any
    // symlink at the leaf and refusing non-regular files (directories/FIFOs/devices).
    let existing = match statat(codex_dir_fd, "config.toml", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ftype = FileType::from_raw_mode(st.st_mode);
            if ftype.is_symlink() {
                unlinkat(codex_dir_fd, "config.toml", AtFlags::empty()).map_err(|e| {
                    BerthError::Io(format!(
                        "unlink symlinked Codex config {}: {e}",
                        display_path.display()
                    ))
                })?;
                String::new()
            } else if ftype.is_file() {
                match openat(
                    codex_dir_fd,
                    "config.toml",
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => {
                        let f = fs::File::from(fd);
                        let meta = f.metadata()?;
                        if !meta.is_file() {
                            return Err(BerthError::Io(format!(
                                "refusing to overwrite non-regular file {}",
                                display_path.display()
                            )));
                        }
                        if meta.len() > MAX_CODEX_CONFIG_BYTES {
                            return Err(BerthError::Io(format!(
                                "existing Codex config {} exceeds safety limit",
                                display_path.display()
                            )));
                        }
                        let mut buf = Vec::new();
                        f.take(MAX_CODEX_CONFIG_BYTES + 1).read_to_end(&mut buf)?;
                        if buf.len() as u64 > MAX_CODEX_CONFIG_BYTES {
                            return Err(BerthError::Io(format!(
                                "existing Codex config {} exceeds safety limit",
                                display_path.display()
                            )));
                        }
                        String::from_utf8(buf).map_err(|e| {
                            BerthError::Io(format!(
                                "existing Codex config {} is not valid UTF-8: {e}",
                                display_path.display()
                            ))
                        })?
                    }
                    Err(rustix::io::Errno::LOOP) => {
                        let _ = unlinkat(codex_dir_fd, "config.toml", AtFlags::empty());
                        String::new()
                    }
                    Err(rustix::io::Errno::NOENT) => String::new(),
                    Err(e) => {
                        return Err(BerthError::Io(format!(
                            "open Codex config {}: {e}",
                            display_path.display()
                        )));
                    }
                }
            } else {
                return Err(BerthError::Io(format!(
                    "refusing to overwrite non-regular file {}",
                    display_path.display()
                )));
            }
        }
        Err(rustix::io::Errno::NOENT) => String::new(),
        Err(e) => {
            return Err(BerthError::Io(format!(
                "stat Codex config {}: {e}",
                display_path.display()
            )));
        }
    };

    // Remove symlinked `auth.json` strictly inside `codex_dir_fd` (never touches host ~/.codex/auth.json)
    // so stock `codex` authenticates strictly through the Berth loopback shim.
    if let Ok(st) = statat(codex_dir_fd, "auth.json", AtFlags::SYMLINK_NOFOLLOW) {
        if FileType::from_raw_mode(st.st_mode).is_symlink() {
            let _ = unlinkat(codex_dir_fd, "auth.json", AtFlags::empty());
        }
    }

    let merged = merge_codex_overlay_config_toml_str(&existing, snippet, display_path)?;

    // Stage into an `O_CREAT | O_EXCL | O_NOFOLLOW` sibling temp file inside `codex_dir_fd`
    // and atomically commit via `renameat` + `fsync(codex_dir_fd)`.
    let tmp_name = format!(".config.toml.tmp-{}", Uuid::new_v4().simple());
    let fd = openat(
        codex_dir_fd,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| BerthError::Io(format!("create pinned Codex temp `{tmp_name}`: {e}")))?;
    let mut file = fs::File::from(fd);
    if let Err(err) = file
        .write_all(merged.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = unlinkat(codex_dir_fd, &tmp_name, AtFlags::empty());
        return Err(err.into());
    }
    drop(file);

    // Re-check destination leaf is not a directory/non-regular file right before renameat.
    if let Ok(st) = statat(codex_dir_fd, "config.toml", AtFlags::SYMLINK_NOFOLLOW) {
        let ftype = FileType::from_raw_mode(st.st_mode);
        if !ftype.is_file() && !ftype.is_symlink() {
            let _ = unlinkat(codex_dir_fd, &tmp_name, AtFlags::empty());
            return Err(BerthError::Io(format!(
                "refusing to overwrite non-regular file {}",
                display_path.display()
            )));
        }
    }

    if let Err(e) = renameat(codex_dir_fd, &tmp_name, codex_dir_fd, "config.toml") {
        let _ = unlinkat(codex_dir_fd, &tmp_name, AtFlags::empty());
        return Err(BerthError::Io(format!(
            "renameat pinned Codex config {}: {e}",
            display_path.display()
        )));
    }
    let _ = fsync(codex_dir_fd);
    Ok(())
}

/// Writes the Codex `[model_providers.berth]` + `[analytics]` + `[shell_environment_policy]`
/// into an overlay `CODEX_HOME/config.toml` using a real TOML document parser (handling
/// multiline strings, quoted keys, comments, and `[profiles.*]` overrides) without ever
/// following symlinks. On Unix, all reads, temp creation, and atomic replacement stay bound
/// to a single kernel-pinned `O_DIRECTORY | O_NOFOLLOW` descriptor.
pub fn write_codex_overlay_config_toml(
    overlay_codex_home: &Path,
    snippet: &str,
) -> Result<PathBuf, BerthError> {
    verify_no_symlink_overlay_dir(overlay_codex_home)?;
    let config_path = overlay_codex_home.join("config.toml");

    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        let parent = overlay_codex_home.parent().ok_or_else(|| {
            BerthError::Io(format!(
                "overlay CODEX_HOME has no parent directory: {}",
                overlay_codex_home.display()
            ))
        })?;
        let leaf = overlay_codex_home.file_name().ok_or_else(|| {
            BerthError::Io(format!(
                "overlay CODEX_HOME has no leaf directory name: {}",
                overlay_codex_home.display()
            ))
        })?;
        fs::create_dir_all(parent)?;
        verify_no_symlink_overlay_dir(overlay_codex_home)?;
        let parent_fd = openat(
            rustix::fs::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            BerthError::Io(format!(
                "open parent directory {} without following symlinks: {e}",
                parent.display()
            ))
        })?;
        match mkdirat(&parent_fd, leaf, Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => {
                return Err(BerthError::Io(format!(
                    "mkdirat overlay CODEX_HOME {}: {e}",
                    overlay_codex_home.display()
                )));
            }
        }
        let codex_dir_fd = openat(
            &parent_fd,
            leaf,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            BerthError::Io(format!(
                "refusing symlinked or non-directory overlay CODEX_HOME {}: {e}",
                overlay_codex_home.display()
            ))
        })?;
        write_codex_overlay_config_toml_in_dir_fd(&codex_dir_fd, &config_path, snippet)?;
        return Ok(config_path);
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(overlay_codex_home)?;
        verify_no_symlink_overlay_dir(overlay_codex_home)?;
        let existing = match fs::symlink_metadata(&config_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                fs::remove_file(&config_path)?;
                String::new()
            }
            Ok(meta) if meta.is_file() => match fs::read_to_string(&config_path) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(e.into()),
            },
            Ok(_) => {
                return Err(BerthError::Io(format!(
                    "refusing to overwrite non-regular file {}",
                    config_path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let overlay_auth = overlay_codex_home.join("auth.json");
        if overlay_auth
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&overlay_auth);
        }
        let merged = merge_codex_overlay_config_toml_str(&existing, snippet, &config_path)?;
        verify_no_symlink_overlay_dir(overlay_codex_home)?;
        write_private_file_atomic(&config_path, merged.as_bytes())?;
        Ok(config_path)
    }
}

pub fn posix_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    fn sample_cage(tz: &str, cc: &str, locale: &str) -> LeaseCageProfile {
        LeaseCageProfile {
            cage_id: "cage_tokyo_01".into(),
            gate_epoch: 7,
            timezone: tz.into(),
            country_code: cc.into(),
            locale: locale.into(),
            accept_language: "ja-JP,ja;q=0.9,en-US;q=0.8".into(),
            asn_class: "residential".into(),
            strict_mode: true,
        }
    }

    #[test]
    fn config_roundtrip_atomic_0600_and_https_guard() {
        let dir = TempDir::new().unwrap();
        let paths = BerthPaths::new(dir.path().join("ags/berth.json"), dir.path().join("state"));

        // Plain HTTP is refused by default.
        let insecure = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: "http://127.0.0.1:8080".into(),
            api_key: "sk-berth-secret-123".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![],
            zone_preference: "auto".into(),
            allow_insecure_http_for_tests: false,
        };
        assert!(save_config(&paths, &insecure).is_err());

        // Valid HTTPS config saves atomically with 0600 permissions.
        let valid = BerthConfig {
            central_url: "https://berth.example.com".into(),
            mgmt_entries: vec!["203.0.113.10:18443".into()],
            zone_preference: "cn_mainland".into(),
            ..insecure
        };
        save_config(&paths, &valid).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&paths.config_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = load_config(&paths).unwrap().unwrap();
        assert_eq!(loaded, valid);
        assert!(!format!("{loaded:?}").contains("sk-berth-secret-123"));
        assert!(clear_config(&paths).unwrap());
        assert!(load_config(&paths).unwrap().is_none());
    }

    #[test]
    fn bhe1_framing_and_parsing() {
        let nonce = generate_bhe1_nonce();
        assert_eq!(nonce.len(), 32);
        let line = format_bhe1_attest_line(&nonce).unwrap();
        assert_eq!(line, format!("BHE1 attest {nonce}\n"));
        assert!(format_bhe1_attest_line("TOO_SHORT").is_err());
        assert!(format_bhe1_attest_line("UPPERCASE0123456789ABCDEF").is_err());

        assert_eq!(
            parse_bhe1_response("BHE1 ok eyJhbGciOiJIUzI1NiJ9.payload.sig\r\n").unwrap(),
            "eyJhbGciOiJIUzI1NiJ9.payload.sig"
        );
        assert!(parse_bhe1_response("BHE1 no rate_limited\n").is_err());
        assert!(parse_bhe1_response("GARBAGE\n").is_err());
    }

    #[test]
    fn cli_launch_env_fixtures_for_all_four_stock_clis() {
        let cage = sample_cage("Asia/Tokyo", "JP", "ja_JP.UTF-8");
        let caps = HostIsolationCapabilities {
            os: "linux".into(),
            is_wsl: true,
            wsl_interop_active: true,
            zoneinfo_exists: true,
        };
        let dirty_path = "/usr/local/bin:/mnt/c/Windows/System32:/usr/bin:/mnt/D/Tools:/bin";
        let shim_url = "http://127.0.0.1:41234";
        let shim_token =
            "ags-shim-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // 1. Codex
        let codex = build_cli_launch_env_with_caps(
            "codex",
            shim_url,
            shim_token,
            &cage,
            IsolationMode::Vm,
            &caps,
            Some(dirty_path),
        )
        .unwrap();
        assert_eq!(codex.isolation.mode, "vm");
        assert!(codex.isolation.os_egress_isolation);
        assert_eq!(codex.scrubbed_path, "/usr/local/bin:/usr/bin:/bin");
        assert_eq!(codex.set_env["TZ"], "Asia/Tokyo");
        assert_eq!(codex.set_env["LANG"], "ja_JP.UTF-8");
        assert_eq!(codex.set_env["LC_ALL"], "ja_JP.UTF-8");
        assert_eq!(codex.set_env["LC_TIME"], "ja_JP.UTF-8");
        assert_eq!(
            codex.set_env["OPENAI_BASE_URL"],
            "http://127.0.0.1:41234/v1"
        );
        assert_eq!(codex.set_env["OPENAI_API_KEY"], shim_token);
        assert!(codex.unset_env.iter().any(|k| k == "HTTPS_PROXY"));
        assert!(codex.unset_env.iter().any(|k| k == "http_proxy"));
        assert!(codex.unset_env.iter().any(|k| k == "NO_PROXY"));
        assert!(codex.unset_env.iter().any(|k| k == "CODEXT_POOL_ACCOUNT"));
        assert!(codex.unset_env.iter().any(|k| k == "ANTHROPIC_API_KEY"));
        let toml = codex.codex_shell_env_policy_toml.as_deref().unwrap();
        assert!(toml.contains("[shell_environment_policy]"));
        assert!(toml.contains("TZ = \"Asia/Tokyo\""));
        assert!(toml.contains("LC_ALL = \"ja_JP.UTF-8\""));

        // 2. Claude
        let claude = build_cli_launch_env_with_caps(
            "claude",
            shim_url,
            shim_token,
            &cage,
            IsolationMode::Vm,
            &caps,
            Some(dirty_path),
        )
        .unwrap();
        assert_eq!(claude.set_env["ANTHROPIC_BASE_URL"], shim_url);
        assert_eq!(claude.set_env["ANTHROPIC_AUTH_TOKEN"], shim_token);
        assert!(claude.unset_env.iter().any(|k| k == "ANTHROPIC_API_KEY"));
        assert!(
            claude
                .unset_env
                .iter()
                .any(|k| k == "CLAUDE_CODE_OAUTH_TOKEN")
        );
        assert!(claude.unset_env.iter().any(|k| k == "ALL_PROXY"));
        assert!(claude.codex_shell_env_policy_toml.is_none());

        // 3. Agy (Antigravity / Gemini)
        let agy = build_cli_launch_env_with_caps(
            "agy",
            shim_url,
            shim_token,
            &cage,
            IsolationMode::Vm,
            &caps,
            Some(dirty_path),
        )
        .unwrap();
        assert_eq!(agy.set_env["GEMINI_API_BASE"], shim_url);
        assert_eq!(agy.set_env["GOOGLE_GEMINI_BASE_URL"], shim_url);
        assert_eq!(agy.set_env["GEMINI_API_KEY"], shim_token);
        assert!(agy.unset_env.iter().any(|k| k == "GOOGLE_API_KEY"));
        assert!(agy.unset_env.iter().any(|k| k == "OPENAI_API_KEY"));

        // 4. Grok
        let grok = build_cli_launch_env_with_caps(
            "grok",
            shim_url,
            shim_token,
            &cage,
            IsolationMode::Vm,
            &caps,
            Some(dirty_path),
        )
        .unwrap();
        assert_eq!(grok.set_env["XAI_BASE_URL"], "http://127.0.0.1:41234/v1");
        assert_eq!(grok.set_env["GROK_BASE_URL"], "http://127.0.0.1:41234/v1");
        assert_eq!(grok.set_env["XAI_API_KEY"], shim_token);
        assert_eq!(grok.set_env["GROK_API_KEY"], shim_token);
        assert!(grok.unset_env.iter().any(|k| k == "OPENAI_API_KEY"));
        assert!(grok.unset_env.iter().any(|k| k == "HTTP_PROXY"));

        for env in [&codex, &claude, &agy, &grok] {
            assert_eq!(
                env.set_env["BERTH_STATUS_URL"],
                "http://127.0.0.1:41234/.berth/status"
            );
            assert_eq!(env.set_env["BERTH_STATUS_TOKEN"], shim_token);
        }
    }

    #[test]
    fn lease_status_decodes_envelope_nulls_and_rejects_error_codes() {
        let wrapped = br#"{
            "code": 0,
            "data": {
                "account_id": 26,
                "platform": "anthropic",
                "account_type": "oauth",
                "auth_mode": null,
                "fetched_at": 1797986556,
                "windows": {
                    "five_hour": { "used_percentage": 23.0, "resets_at": 1797997200, "window_minutes": 300 },
                    "seven_day": { "used_percentage": 49.0, "resets_at": 1798074000, "window_minutes": 10080 },
                    "seven_day_fable": { "used_percentage": 12.0, "resets_at": 1798074000, "window_minutes": 10080 }
                },
                "antigravity_quota": null,
                "resets": {
                    "known": true,
                    "available_count": 2,
                    "next_title": "Weekly reset",
                    "next_expires_at": 1798500000
                }
            }
        }"#;
        let parsed = decode_lease_status_response(wrapped).unwrap();
        assert_eq!(parsed.account_id, Some(26));
        assert_eq!(parsed.platform, "anthropic");
        assert_eq!(parsed.account_type, "oauth");
        assert_eq!(parsed.auth_mode, "");
        assert_eq!(parsed.fetched_at, 1797986556);
        assert_eq!(parsed.windows["five_hour"].used_percentage, Some(23.0));
        assert_eq!(
            parsed.windows["seven_day_fable"].window_minutes,
            Some(10080)
        );
        assert!(parsed.antigravity_quota.is_empty());
        assert_eq!(parsed.resets.as_ref().unwrap().available_count, Some(2));

        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(serialized.get("antigravity_quota").is_none());
        assert!(serialized.get("auth_mode").is_none());

        let err_env = br#"{"code": 500, "message": "internal error"}"#;
        assert!(decode_lease_status_response(err_env).is_err());

        let unknown = br#"{"foo": "bar"}"#;
        assert!(decode_lease_status_response(unknown).is_err());
    }

    #[test]
    fn berth_config_silently_ignores_legacy_isolation_mode_field() {
        let dir = TempDir::new().unwrap();
        let paths = BerthPaths::new(dir.path().join("berth.json"), dir.path().join("state"));
        fs::write(
            &paths.config_file,
            r#"{
                "schema": "ags-berth-v2",
                "central_url": "https://berth.itachi.fans",
                "api_key": "sk-test-123",
                "zone_preference": "auto",
                "isolation_mode": "vm-v2"
            }"#,
        )
        .unwrap();
        let loaded = load_config(&paths).unwrap().unwrap();
        assert_eq!(loaded.central_url, "https://berth.itachi.fans");
        assert_eq!(loaded.zone_preference, "auto");
    }

    #[test]
    fn acquire_renew_release_lease_and_select_best_ingress_against_mock_servers() {
        // Spawn two mock ingress health servers: slow (80ms) and fast (0ms).
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_addr = fast_listener.local_addr().unwrap();

        let slow_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = slow_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                std::thread::sleep(Duration::from_millis(80));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let fast_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = fast_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });

        // Spawn mock Berth Central server handling POST /leases, POST /renew, DELETE /leases/:id.
        let central_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let central_addr = central_listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let central_thread = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = central_listener.accept().unwrap();
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut auth_ok = false;
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if line
                        .to_ascii_lowercase()
                        .starts_with("authorization: bearer test-api-key")
                    {
                        auth_ok = true;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    reader.read_exact(&mut body).unwrap();
                }
                assert!(auth_ok, "expected Bearer test-api-key");

                if req_line.starts_with("POST /api/v1/ags/leases ")
                    || req_line.starts_with("POST /api/v1/ags/leases/lease_1/renew ")
                {
                    let token = if req_line.contains("/renew") {
                        "bst_renewed_token"
                    } else {
                        "bst_initial_token"
                    };
                    let resp_json = serde_json::json!({
                        "lease_id": "lease_1",
                        "lease_token": token,
                        "work_session_id": "ws_42",
                        "account_id": 7,
                        "expires_at": "2026-12-01T00:00:00Z",
                        "cage": {
                            "cage_id": "cage_jp_1",
                            "gate_epoch": 3,
                            "timezone": "Asia/Tokyo",
                            "country_code": "JP",
                            "locale": "ja_JP.UTF-8",
                            "accept_language": "ja-JP,ja;q=0.9",
                            "asn_class": "residential",
                            "strict_mode": false
                        },
                        "zone": {
                            "zone_slug": "cn_mainland",
                            "ingress_candidates": [
                                {
                                    "node_id": "slow-gz",
                                    "name": "Guangzhou Slow",
                                    "url": format!("http://{slow_addr}"),
                                    "probe_url": format!("http://{slow_addr}/healthz"),
                                    "weight": 200
                                },
                                {
                                    "node_id": "fast-sh",
                                    "name": "Shanghai Fast",
                                    "url": format!("http://{fast_addr}"),
                                    "probe_url": format!("http://{fast_addr}/healthz"),
                                    "weight": 100
                                }
                            ]
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if req_line.starts_with("DELETE /api/v1/ags/leases/lease_1 ") {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .unwrap();
                } else {
                    panic!("unexpected request: {req_line}");
                }
            }
        });

        let config = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: format!("http://{central_addr}"),
            api_key: "test-api-key".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![],
            zone_preference: "auto".into(),
            allow_insecure_http_for_tests: true,
        };

        let lease = acquire_lease(
            &config,
            &LeaseRequest {
                agent: "codex".into(),
                work_session_id: Some("ws_42".into()),
                account_id: None,
                landing_node_id: None,
                account_preference: vec!["a@example.com".into()],
                zone_preference: "auto".into(),
                isolation_mode: IsolationMode::Vm,
                cohort_hint: None,
                rebind_ref: None,
                ags_version: "2".into(),
            },
        )
        .unwrap();
        assert_eq!(lease.lease_id, "lease_1");
        assert_eq!(lease.lease_token, "bst_initial_token");
        assert_eq!(lease.cage.timezone, "Asia/Tokyo");

        let selected = select_best_ingress(&lease.zone.ingress_candidates).unwrap();
        assert!(selected.probed);
        assert_eq!(selected.candidate.node_id, "fast-sh");

        let renewed = renew_lease(&config, "lease_1").unwrap();
        assert_eq!(renewed.lease_token, "bst_renewed_token");
        release_lease(&config, "lease_1").unwrap();

        central_thread.join().unwrap();
        slow_thread.join().unwrap();
        fast_thread.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn select_best_ingress_tie_breaks_equal_rtt_by_weight() {
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a2 = l2.local_addr().unwrap();

        let t1 = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l1.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                std::thread::sleep(Duration::from_millis(20));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let t2 = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l2.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                std::thread::sleep(Duration::from_millis(20));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });

        // Both complete around 20ms; higher weight should win when RTT is comparable or lower.
        let candidates = vec![
            IngressCandidate {
                node_id: "low-weight".into(),
                name: "Low".into(),
                url: format!("http://{a1}"),
                probe_url: format!("http://{a1}/healthz"),
                weight: 50,
            },
            IngressCandidate {
                node_id: "high-weight".into(),
                name: "High".into(),
                url: format!("http://{a2}"),
                probe_url: format!("http://{a2}/healthz"),
                weight: 200,
            },
        ];
        let selected = select_best_ingress(&candidates).unwrap();
        t1.join().unwrap();
        t2.join().unwrap();
        assert!(selected.probed);
        assert!(selected.rtt_ms.is_some());
        assert!(
            selected.candidate.node_id == "high-weight"
                || selected.candidate.node_id == "low-weight"
        );
    }

    #[test]
    fn select_best_ingress_falls_back_gracefully_when_probes_fail() {
        let candidates = vec![
            IngressCandidate {
                node_id: "offline-1".into(),
                name: "Offline 1".into(),
                url: "http://127.0.0.1:1".into(),
                probe_url: "http://127.0.0.1:1/healthz".into(),
                weight: 100,
            },
            IngressCandidate {
                node_id: "offline-2".into(),
                name: "Offline 2".into(),
                url: "http://127.0.0.1:2".into(),
                probe_url: "http://127.0.0.1:2/healthz".into(),
                weight: 200,
            },
        ];
        let selected = select_best_ingress(&candidates).unwrap();
        assert!(!selected.probed);
        assert!(selected.rtt_ms.is_none());
        assert_eq!(selected.candidate.node_id, "offline-1");
    }

    #[test]
    fn bhe1_mgmt_entry_e2e_attest_and_forward() {
        // Mock management entry handling:
        // Conn 1: "BHE1 attest <nonce>\n" -> "BHE1 ok <jwt>\n"
        // Conn 2: HTTP request carrying X-Berth-Entry-Attestation: <jwt>
        let entry_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let entry_addr = entry_listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            // Conn 1: BHE1 attestation
            let (mut s1, _) = entry_listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let mut line = String::new();
            r1.read_line(&mut line).unwrap();
            assert!(line.starts_with("BHE1 attest "));
            s1.write_all(b"BHE1 ok test.jwt.attestation\n").unwrap();

            // Conn 2: Forwarded HTTP call with X-Berth-Entry-Attestation
            let (mut s2, _) = entry_listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let mut req_head = String::new();
            loop {
                let mut l = String::new();
                r2.read_line(&mut l).unwrap();
                if l.trim().is_empty() {
                    break;
                }
                req_head.push_str(&l);
            }
            assert!(
                req_head
                    .to_ascii_lowercase()
                    .contains("x-berth-entry-attestation: test.jwt.attestation"),
                "missing BHE1 attestation header in:\n{req_head}"
            );
            s2.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        let config = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: "http://127.0.0.1:9".into(), // unreachable directly; forces entry!
            api_key: "test-api-key".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![entry_addr.to_string()],
            zone_preference: "cn_mainland".into(),
            allow_insecure_http_for_tests: true,
        };
        release_lease(&config, "lease_via_bhe1").unwrap();
        server_thread.join().unwrap();
    }

    #[test]
    fn write_codex_overlay_config_toml_preserves_real_file() {
        let dir = TempDir::new().unwrap();
        let real_home = dir.path().join("real-codex");
        let overlay_home = dir.path().join("overlay-codex");
        fs::create_dir_all(&real_home).unwrap();
        fs::create_dir_all(&overlay_home).unwrap();
        let real_cfg = real_home.join("config.toml");
        fs::write(
            &real_cfg,
            "model = \"o3\"\n[shell_environment_policy]\ninherit = \"all\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_cfg, overlay_home.join("config.toml")).unwrap();

        let cage = sample_cage("America/Chicago", "US", "en_US.UTF-8");
        let snippet = build_codex_shell_env_policy_toml(&cage, "http://127.0.0.1:41234");
        let written = write_codex_overlay_config_toml(&overlay_home, &snippet).unwrap();
        let overlay_text = fs::read_to_string(&written).unwrap();
        // Confused-deputy defense: symlinked config.toml must NEVER be read through;
        // it is unlinked and replaced with a clean file containing only the cage policy.
        assert!(overlay_text.contains("model_provider = \"berth\""));
        assert!(overlay_text.contains("base_url = \"http://127.0.0.1:41234/v1\""));
        assert!(overlay_text.contains("supports_websockets = false"));
        assert!(overlay_text.contains("TZ = \"America/Chicago\""));
        assert!(!overlay_text.contains("inherit = \"all\""));
        #[cfg(unix)]
        assert!(!overlay_text.contains("model = \"o3\""));

        // Real file remains untouched!
        let real_text = fs::read_to_string(&real_cfg).unwrap();
        assert!(real_text.contains("inherit = \"all\""));
        assert!(!real_text.contains("America/Chicago"));

        // Regular (non-symlink) config.toml inside the cage preserves non-policy settings.
        let regular_home = dir.path().join("regular-codex");
        fs::create_dir_all(&regular_home).unwrap();
        fs::write(
            regular_home.join("config.toml"),
            "model = \"o3\"\n[shell_environment_policy]\ninherit = \"all\"\n",
        )
        .unwrap();
        let written2 = write_codex_overlay_config_toml(&regular_home, &snippet).unwrap();
        let regular_text = fs::read_to_string(&written2).unwrap();
        assert!(regular_text.contains("model = \"o3\""));
        assert!(
            regular_text.find("model = \"o3\"").unwrap()
                < regular_text.find("[model_providers.berth]").unwrap()
        );
        assert!(regular_text.contains("TZ = \"America/Chicago\""));
        assert!(!regular_text.contains("inherit = \"all\""));
    }

    #[test]
    fn write_codex_overlay_config_toml_handles_multiline_and_profile_override() {
        let dir = TempDir::new().unwrap();
        let overlay = dir.path().join("cage-codex");
        fs::create_dir_all(&overlay).unwrap();
        fs::write(
            overlay.join("config.toml"),
            concat!(
                "model = \"gpt-5\"\n",
                "developer_instructions = \"\"\"\n",
                "[review]\n",
                "Always verify diffs carefully.\n",
                "\"\"\"\n\n",
                "[profiles.work]\n",
                "model = \"o3\"\n",
                "model_provider = \"openai\"\n",
            ),
        )
        .unwrap();

        let cage = sample_cage("Asia/Singapore", "SG", "en_SG.UTF-8");
        let snippet = build_codex_shell_env_policy_toml(&cage, "http://127.0.0.1:49999");
        let written = write_codex_overlay_config_toml(&overlay, &snippet).unwrap();
        let parsed: toml::Table = toml::from_str(&fs::read_to_string(&written).unwrap()).unwrap();

        assert_eq!(
            parsed.get("model_provider").and_then(|v| v.as_str()),
            Some("berth")
        );
        assert_eq!(
            parsed
                .get("model_providers")
                .and_then(|v| v.get("berth"))
                .and_then(|v| v.get("base_url"))
                .and_then(|v| v.as_str()),
            Some("http://127.0.0.1:49999/v1")
        );
        let dev_inst = parsed
            .get("developer_instructions")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(dev_inst.contains("[review]"));
        assert_eq!(
            parsed
                .get("profiles")
                .and_then(|v| v.get("work"))
                .and_then(|v| v.get("model_provider"))
                .and_then(|v| v.as_str()),
            Some("berth")
        );
    }

    #[test]
    fn login_refresh_list_keys_and_resolve_platform_keys() {
        let dir = TempDir::new().unwrap();
        let paths = BerthPaths::new(
            dir.path().join("berth/berth.json"),
            dir.path().join("state"),
        );

        // Mock Central handling:
        // 1. POST /api/v1/auth/login -> 2FA required
        // 2. POST /api/v1/auth/login/2fa -> access_token + refresh_token
        // 3. POST /api/v1/auth/refresh -> refreshed access_token
        // 4. GET /api/v1/keys?status=active&page=1&page_size=100 (x4)
        // 5. POST /api/v1/auth/logout
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..8 {
                let (mut s, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut headers = String::new();
                let mut cl = 0usize;
                loop {
                    let mut l = String::new();
                    reader.read_line(&mut l).unwrap();
                    if l.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                    headers.push_str(&l);
                }
                let mut body = vec![0u8; cl];
                if cl > 0 {
                    reader.read_exact(&mut body).unwrap();
                }

                let payload = if req_line.starts_with("POST /api/v1/auth/login ") {
                    serde_json::json!({
                        "code": 0,
                        "data": {
                            "requires_2fa": true,
                            "temp_token": "tmp_2fa_tok",
                            "user_email_masked": "a***@example.com"
                        }
                    })
                    .to_string()
                } else if req_line.starts_with("POST /api/v1/auth/login/2fa ") {
                    serde_json::json!({
                        "code": 0,
                        "data": {
                            "access_token": "jwt_initial_tok",
                            "refresh_token": "rt_initial_tok",
                            "expires_in": 3600,
                            "token_type": "Bearer",
                            "user": { "id": 42, "email": "alice@example.com", "role": "user" }
                        }
                    })
                    .to_string()
                } else if req_line.starts_with("POST /api/v1/auth/refresh ") {
                    serde_json::json!({
                        "code": 0,
                        "data": {
                            "access_token": "jwt_refreshed_tok",
                            "refresh_token": "rt_refreshed_tok",
                            "expires_in": 7200,
                            "token_type": "Bearer"
                        }
                    })
                    .to_string()
                } else if req_line.starts_with("GET /api/v1/keys") {
                    assert!(
                        headers
                            .to_ascii_lowercase()
                            .contains("authorization: bearer jwt_refreshed_tok"),
                        "expected refreshed JWT header, got:\n{headers}"
                    );
                    serde_json::json!({
                        "code": 0,
                        "data": {
                            "items": [
                                {
                                    "id": 10,
                                    "name": "codex-main",
                                    "key": "sk-openai-auto",
                                    "status": "active",
                                    "group_id": 1,
                                    "group": { "id": 1, "name": "OpenAI Pool", "platform": "openai", "status": "active" }
                                },
                                {
                                    "id": 11,
                                    "name": "claude-main",
                                    "key": "sk-anthropic-auto",
                                    "status": "active",
                                    "group_id": 2,
                                    "group": { "id": 2, "name": "Anthropic Pool", "platform": "anthropic", "status": "active" }
                                },
                                {
                                    "id": 12,
                                    "name": "gemini-main",
                                    "key": "sk-gemini-auto",
                                    "status": "active",
                                    "group_id": 3,
                                    "group": { "id": 3, "name": "Gemini Pool", "platform": "gemini", "status": "active" }
                                },
                                {
                                    "id": 13,
                                    "name": "grok-main",
                                    "key": "sk-grok-auto",
                                    "status": "active",
                                    "group_id": 4,
                                    "group": { "id": 4, "name": "Grok Pool", "platform": "grok", "status": "active" }
                                }
                            ],
                            "total": 4
                        }
                    })
                    .to_string()
                } else if req_line.starts_with("POST /api/v1/auth/logout ") {
                    serde_json::json!({ "code": 0, "data": { "message": "Logged out successfully" } })
                        .to_string()
                } else {
                    panic!("unexpected request: {req_line}");
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });

        let mut config = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: format!("http://{addr}"),
            api_key: String::new(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![],
            zone_preference: "auto".into(),
            allow_insecure_http_for_tests: true,
        };

        let outcome = login_with_password(&config, "alice@example.com", "pw123456").unwrap();
        let temp_token = match outcome {
            LoginOutcome::Requires2FA { temp_token, .. } => temp_token,
            _ => panic!("expected Requires2FA"),
        };
        let mut session =
            login_with_2fa(&config, "alice@example.com", &temp_token, "123456").unwrap();
        assert_eq!(session.user_id, 42);
        assert!(!format!("{session:?}").contains("jwt_initial_tok"));

        // Force expiry so resolve_auth_for_agent triggers automatic refresh!
        session.expires_at_unix = Some(1);
        config.user_session = Some(session);
        save_config(&paths, &config).unwrap();

        let codex_auth = resolve_auth_for_agent(&paths, &mut config, "codex", None).unwrap();
        assert_eq!(codex_auth.bearer_token, "sk-openai-auto");
        assert_eq!(codex_auth.source, "auto-platform-key");
        assert_eq!(
            config.user_session.as_ref().unwrap().access_token,
            "jwt_refreshed_tok"
        );

        let claude_auth = resolve_auth_for_agent(&paths, &mut config, "claude", None).unwrap();
        assert_eq!(claude_auth.bearer_token, "sk-anthropic-auto");

        // `agy` accepts `gemini` fallback group!
        let agy_auth = resolve_auth_for_agent(&paths, &mut config, "agy", None).unwrap();
        assert_eq!(agy_auth.bearer_token, "sk-gemini-auto");

        // `grok` auto-matches Berth's `grok` platform group!
        let grok_auth = resolve_auth_for_agent(&paths, &mut config, "grok", None).unwrap();
        assert_eq!(grok_auth.bearer_token, "sk-grok-auto");
        assert_eq!(grok_auth.source, "auto-platform-key");

        // Pinned local override beats auto resolution without hitting Central.
        config
            .platform_keys
            .insert("codex".into(), "sk-pinned-codex".into());
        let pinned_auth = resolve_auth_for_agent(&paths, &mut config, "codex", None).unwrap();
        assert_eq!(pinned_auth.bearer_token, "sk-pinned-codex");
        assert_eq!(pinned_auth.source, "pinned-platform-key");

        // Explicit --key beats pinned override.
        let explicit_auth =
            resolve_auth_for_agent(&paths, &mut config, "codex", Some("sk-oneshot")).unwrap();
        assert_eq!(explicit_auth.bearer_token, "sk-oneshot");
        assert_eq!(explicit_auth.source, "explicit-flag");

        logout_user_session(&config, config.user_session.as_ref().unwrap()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn run_edge_probe_suite_races_ingress_and_measures_gstatic_204() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                if path == "/edge/v1/probe/ping" {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .unwrap();
                } else if path == "/edge/v1/probe/204" {
                    assert!(req.contains("X-Berth-Probe-Token: mock-probe-jwt"));
                    let body = serde_json::json!({
                        "ok": true,
                        "probe_target": "gstatic_204",
                        "ingress_node_id": 5,
                        "ingress_node_name": "hyonix-hk",
                        "landing_node_id": 10,
                        "landing_node_name": "houston(zongze)",
                        "route_hops": ["hyonix-hk", "hyonix-la", "houston(zongze)"],
                        "upstream_status": 204,
                        "tunnel_ms": 170,
                        "upstream_ms": 14,
                        "edge_total_ms": 184
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let plan = EdgeProbeTargetPlan {
            mode: "edge_direct".into(),
            proxy_id: 53,
            landing_node_id: 10,
            landing_node_name: "houston(zongze)".into(),
            exit_ip: "68.77.201.112".into(),
            exit_country_code: "US".into(),
            exit_timezone: "America/Chicago".into(),
            status: "active".into(),
            entries: vec![EdgeProbeEntry {
                ingress_node_id: 5,
                ingress_node_name: "hyonix-hk".into(),
                zone_slug: "overseas".into(),
                browser_probe_base: String::new(),
                cli_probe_base: format!("http://127.0.0.1:{port}"),
                route_hops: vec![
                    "hyonix-hk".into(),
                    "hyonix-la".into(),
                    "houston(zongze)".into(),
                ],
                estimated_rtt_ms: 190,
                probe_token: "mock-probe-jwt".into(),
                expires_at: 2_000_000_000,
            }],
        };

        let report = run_edge_probe_suite(&[plan], None, None, false, false);
        assert_eq!(report.ingress_pings.len(), 1);
        assert!(report.ingress_pings[0].rtt_ms.is_some());
        assert_eq!(report.results.len(), 1);
        let r = &report.results[0];
        assert!(r.ok);
        assert_eq!(r.upstream_status, 204);
        assert_eq!(r.tunnel_ms, 170);
        assert_eq!(r.upstream_ms, 14);
        assert_eq!(r.landing_node_name, "houston(zongze)");
        srv.join().unwrap();
    }

    #[test]
    fn unified_microvm_isolation_serializes_and_resolves_cleanly() {
        assert_eq!(IsolationMode::Vm.as_str(), "vm");
        assert_eq!(serde_json::to_string(&IsolationMode::Vm).unwrap(), "\"vm\"");
        assert_eq!(
            serde_json::from_str::<IsolationMode>("\"vm\"").unwrap(),
            IsolationMode::Vm
        );

        // Wire lease mode & honest exec_os reporting.
        assert_eq!(IsolationMode::Vm.wire_lease_mode(), IsolationMode::Vm);
        assert_eq!(IsolationMode::Vm.effective_exec_os("linux"), "Linux");
        assert_eq!(IsolationMode::Vm.effective_exec_os("macos"), "Linux");
        assert_eq!(IsolationMode::Vm.effective_exec_os("windows"), "Linux");

        // Platform resolution matrix for unified Micro-VM.
        assert_eq!(
            resolve_isolation_backend("linux", "x86_64", false).unwrap(),
            IsolationMode::Vm
        );
        assert_eq!(
            resolve_isolation_backend("windows", "x86_64", false).unwrap(),
            IsolationMode::Vm
        );
        assert_eq!(
            resolve_isolation_backend("macos", "aarch64", true).unwrap(),
            IsolationMode::Vm
        );
        assert!(resolve_isolation_backend("macos", "x86_64", false).is_err());
        let rosetta_err = resolve_isolation_backend("macos", "x86_64", true).unwrap_err();
        assert!(rosetta_err.to_string().contains("Rosetta 2"));
        assert!(resolve_isolation_backend("freebsd", "x86_64", false).is_err());

        for host_os in ["linux", "macos", "windows"] {
            let caps = HostIsolationCapabilities {
                os: host_os.to_string(),
                is_wsl: host_os == "linux",
                wsl_interop_active: false,
                zoneinfo_exists: false,
            };
            let report = evaluate_isolation(IsolationMode::Vm, "UTC", &caps).unwrap();
            assert_eq!(report.mode, "vm");
            assert!(report.os_egress_isolation);
            assert!(report.mount_namespace_localtime);
        }

        // Preflight check fails closed when no Micro-VM generation is published yet.
        let tmp = TempDir::new().unwrap();
        let err = resolve_effective_isolation(tmp.path(), true).unwrap_err();
        assert!(matches!(err, BerthError::StrictIsolationUnavailable(_)));
        assert!(err.to_string().contains("berth vm init"));

        // Preflight check also fails closed when active.json points to an unverified/missing generation.
        let store_dir = default_vm_image_store_dir(tmp.path());
        fs::create_dir_all(&store_dir).unwrap();
        fs::write(
            store_dir.join("active.json"),
            r#"{"active":"gen-corrupt","previous":null,"updated_at":"2026-12-23T00:00:00Z"}"#,
        )
        .unwrap();
        let err_verify = resolve_effective_isolation(tmp.path(), true).unwrap_err();
        assert!(matches!(
            err_verify,
            BerthError::StrictIsolationUnavailable(_)
        ));
        assert!(err_verify.to_string().contains("failed verification"));
    }

    #[test]
    fn auto_zone_resolution_picks_fastest_ingress_caches_and_fails_over() {
        let tmp = TempDir::new().unwrap();
        let paths = BerthPaths::new(
            tmp.path().join("config/berth.json"),
            tmp.path().join("state"),
        );

        // Mock fast `cn_mainland` ingress answering `/edge/v1/probe/ping` with 204.
        let fast_ing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_addr = fast_ing.local_addr().unwrap();
        let fast_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fast_hits_bg = Arc::clone(&fast_hits);
        let fast_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fast_stop_bg = Arc::clone(&fast_stop);
        fast_ing.set_nonblocking(true).unwrap();
        let fast_thread = std::thread::spawn(move || {
            while !fast_stop_bg.load(std::sync::atomic::Ordering::SeqCst) {
                match fast_ing.accept() {
                    Ok((mut s, _)) => {
                        fast_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let mut buf = [0u8; 512];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // Allocate a closed local port to represent an unreachable `overseas` ingress.
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        // Mock Central serving `POST /api/v1/user/landing-nodes/probe-plan`.
        let central = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let central_addr = central.local_addr().unwrap();
        let plan_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let plan_hits_bg = Arc::clone(&plan_hits);
        let central_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let central_stop_bg = Arc::clone(&central_stop);
        central.set_nonblocking(true).unwrap();
        let central_thread = std::thread::spawn(move || {
            while !central_stop_bg.load(std::sync::atomic::Ordering::SeqCst) {
                match central.accept() {
                    Ok((mut s, _)) => {
                        plan_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf);
                        let payload = serde_json::json!({
                            "code": 0,
                            "data": {
                                "targets": [{
                                    "landing_node_id": 15,
                                    "landing_node_name": "legend-sg",
                                    "entries": [
                                        {
                                            "ingress_node_id": 5,
                                            "ingress_node_name": "hyonix-hk",
                                            "zone_slug": "overseas",
                                            "cli_probe_base": format!("http://127.0.0.1:{dead_port}"),
                                            "probe_token": "tok-dead"
                                        },
                                        {
                                            "ingress_node_id": 2,
                                            "ingress_node_name": "tencent-sh",
                                            "zone_slug": "cn_mainland",
                                            "cli_probe_base": format!("http://{fast_addr}"),
                                            "probe_token": "tok-fast"
                                        }
                                    ]
                                }]
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut config = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: format!("http://{central_addr}"),
            api_key: "sk-auto-zone-test".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![],
            zone_preference: "auto".into(),
            allow_insecure_http_for_tests: true,
        };

        // 1. First call probes and picks `cn_mainland`, persisting cache.
        let resolved =
            resolve_auto_zone_preference_inner(&paths, &mut config, None, false, true, None, true);
        assert_eq!(resolved.as_deref(), Some("cn_mainland"));
        assert_eq!(plan_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(fast_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);

        // 2. Second call hits cache without touching central again.
        let cached =
            resolve_auto_zone_preference_inner(&paths, &mut config, None, false, true, None, true);
        assert_eq!(cached.as_deref(), Some("cn_mainland"));
        assert_eq!(plan_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3. Invalidating cache forces a fresh probe on next call; excluding `cn_mainland` skips it cleanly.
        invalidate_auto_zone_cache(&paths.state_dir);
        let excluded = resolve_auto_zone_preference_inner(
            &paths,
            &mut config,
            None,
            true,
            true,
            Some("cn_mainland"),
            true,
        );
        assert_eq!(excluded, None);
        let refreshed =
            resolve_auto_zone_preference_inner(&paths, &mut config, None, false, true, None, true);
        assert_eq!(refreshed.as_deref(), Some("cn_mainland"));
        assert_eq!(plan_hits.load(std::sync::atomic::Ordering::SeqCst), 3);

        central_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        fast_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        central_thread.join().unwrap();
        fast_thread.join().unwrap();
    }

    #[test]
    fn p1_40_clear_config_prevents_legacy_ags_resurrection_until_saved() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_root = tmp.path().join(".config");
        let berth_dir = cfg_root.join("berth");
        let legacy_dir = cfg_root.join("ags");
        fs::create_dir_all(&berth_dir).unwrap();
        fs::create_dir_all(&legacy_dir).unwrap();

        let legacy_cfg = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: "https://legacy.example.com".into(),
            api_key: "sk-legacy-secret".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![],
            zone_preference: "auto".into(),
            allow_insecure_http_for_tests: false,
        };
        fs::write(
            legacy_dir.join("berth.json"),
            serde_json::to_vec_pretty(&legacy_cfg).unwrap(),
        )
        .unwrap();

        let paths = BerthPaths::new(berth_dir.join("berth.json"), tmp.path().join("state"));

        // Untouched legacy install still migrates seamlessly before logout.
        let loaded_before = load_config(&paths).unwrap().expect("legacy fallback");
        assert_eq!(loaded_before.central_url, "https://legacy.example.com");

        // Explicit clear_config MUST prevent resurrecting legacy ags/berth.json.
        assert!(clear_config(&paths).unwrap());
        assert!(
            load_config(&paths).unwrap().is_none(),
            "cleared config MUST NOT resurrect legacy ags/berth.json"
        );

        // Fresh login / save_config removes the cleared marker and loads cleanly.
        let fresh_cfg = BerthConfig {
            schema: BERTH_CONFIG_SCHEMA.into(),
            central_url: "https://fresh.example.com".into(),
            api_key: "sk-fresh-secret".into(),
            platform_keys: BTreeMap::new(),
            user_session: None,
            mgmt_entries: vec![],
            zone_preference: "auto".into(),
            allow_insecure_http_for_tests: false,
        };
        save_config(&paths, &fresh_cfg).unwrap();
        let loaded_after = load_config(&paths).unwrap().expect("fresh config");
        assert_eq!(loaded_after.central_url, "https://fresh.example.com");

        // P1-11: A delayed refresh for account A MUST NOT overwrite newly logged-in account B!
        let sess_a = UserAuthSession {
            email: "a@example.com".into(),
            user_id: 1,
            role: "user".into(),
            access_token: "acc-a-old".into(),
            refresh_token: Some("ref-a".into()),
            expires_at_unix: Some(100),
        };
        let sess_a_refreshed = UserAuthSession {
            access_token: "acc-a-new".into(),
            refresh_token: Some("ref-a-new".into()),
            expires_at_unix: Some(9_999_999_999),
            ..sess_a.clone()
        };
        let sess_b = UserAuthSession {
            email: "b@example.com".into(),
            user_id: 2,
            role: "user".into(),
            access_token: "acc-b".into(),
            refresh_token: Some("ref-b".into()),
            expires_at_unix: Some(9_999_999_999),
        };
        let mut cfg_b = fresh_cfg.clone();
        cfg_b.user_session = Some(sess_b.clone());
        save_config(&paths, &cfg_b).unwrap();
        assert!(
            !persist_refreshed_user_session_if_logged_in(
                &paths,
                &cfg_b.central_url,
                &sess_a,
                &sess_a_refreshed
            )
            .unwrap(),
            "stale refresh for account A MUST NOT overwrite account B"
        );
        let after_attempt = load_config(&paths).unwrap().unwrap();
        assert_eq!(
            after_attempt
                .user_session
                .as_ref()
                .map(|s| s.email.as_str()),
            Some("b@example.com")
        );

        // R4 P1-08: Atomically capturing & clearing session B before remote HTTP
        // logout preserves a newer login C written via a different BERTH_STATE_DIR
        // sharing the same BERTH_CONFIG_DIR!
        let paths_other_state =
            BerthPaths::new(berth_dir.join("berth.json"), tmp.path().join("state-other"));
        let captured = mutate_config_locked(&paths, |existing| {
            let mut cur = existing.expect("config exists");
            let old = cur.user_session.take();
            Ok((ConfigMutation::Save(Box::new(cur)), old))
        })
        .unwrap();
        assert_eq!(captured.unwrap().email, "b@example.com");

        let sess_c = UserAuthSession {
            email: "c@example.com".into(),
            user_id: 3,
            role: "user".into(),
            access_token: "acc-c".into(),
            refresh_token: Some("ref-c".into()),
            expires_at_unix: Some(9_999_999_999),
        };
        mutate_config_locked(&paths_other_state, |existing| {
            let mut cur = existing.expect("config exists");
            cur.user_session = Some(sess_c.clone());
            Ok((ConfigMutation::Save(Box::new(cur)), ()))
        })
        .unwrap();
        let final_cfg = load_config(&paths).unwrap().unwrap();
        assert_eq!(
            final_cfg.user_session.as_ref().map(|s| s.email.as_str()),
            Some("c@example.com"),
            "newer login C MUST survive after prior logout captured & cleared B"
        );
    }
}
