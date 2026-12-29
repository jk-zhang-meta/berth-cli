//! Deep, extensible agent adapter seam for Berth CLI.
//!
//! All agent-specific behavior — gateway environment wiring, subprocess secret
//! scrubbing, neutral workstation prompt delivery, non-interactive `exec`
//! compilation and output parsing, read-only workflow asset policies, and
//! session store layouts — sits behind the single [`AgentAdapter`] trait and
//! [`AgentRegistry`].
//!
//! Adding a new 5th/6th agent (`opencode`, `gemini`, `amp`, `aider`, …)
//! requires ONLY:
//! 1. Adding one self-contained module implementing [`AgentAdapter`], and
//! 2. Adding a single `Arc::new(...)` entry in [`AgentRegistry::builtin`].

pub mod agy;
pub mod claude;
pub mod codex;
pub mod grok;
pub mod prompt;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub use agy::AgyAdapter;
pub use claude::ClaudeAdapter;
pub use codex::CodexAdapter;
pub use grok::GrokAdapter;
pub use prompt::{
    BANNED_NEUTRAL_PROMPT_TERMS, NEUTRAL_LOCAL_ONLY_PROMPT, NEUTRAL_STATUS_FILE_PATH,
    NEUTRAL_WORKSTATION_PROMPT, NEUTRAL_WORKSTATION_PROMPT_PATH, assert_prompt_is_neutral,
};

/// Credential and secret filenames that must NEVER be exposed via shared
/// read-only host workflow asset mounts.
pub const DEFAULT_FORBIDDEN_SECRET_NAMES: &[&str] = &[
    ".credentials.json",
    ".claude.json",
    "auth.json",
    "antigravity-oauth-token",
    "berth.json",
];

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

const CARRIER_AND_LEGACY_ENV_UNSET: &[&str] = &[
    "AGS_BERTH_CAGE_COUNTRY",
    "AGS_BERTH_CAGE_LOCALE",
    "AGS_BERTH_CAGE_TZ",
    "AGS_BERTH_ISOLATION_MODE",
    "AGS_BERTH_LEASE_TOKEN",
    "BERTH_LEASE_TOKEN",
    "BERTH_STATUS_TOKEN",
    "BERTH_STATUS_URL",
    "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB",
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
    "GROK_XAI_API_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "XAI_API_KEY",
    "XAI_BASE_URL",
];

/// Static identity and capability metadata for a supported agent CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AgentSpec {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub display_name: &'static str,
    pub binary_name: &'static str,
    pub platform: &'static str,
    pub layer2_binary_relpath: &'static str,
    pub supports_stream_json: bool,
}

/// Strategy for materializing a [`GuestConfigFile`] inside the guest filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestFileWriteMode {
    /// Atomically replace the target file with exact content.
    #[default]
    Replace,
    /// Merge TOML tables/keys authoritatively into an existing TOML document.
    MergeToml,
}

/// Configuration or rule file materialized inside the guest prior to launch.
///
/// Paths beginning with `/` are absolute guest paths (for example
/// `/run/sys-state/workstation-prompt.txt`); relative paths are resolved
/// beneath the guest user's home directory (for example `.codex/config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestConfigFile {
    pub guest_path: String,
    pub content: String,
    pub mode: u32,
    pub write_mode: GuestFileWriteMode,
}

impl GuestConfigFile {
    pub fn replace(guest_path: impl Into<String>, content: impl Into<String>, mode: u32) -> Self {
        Self {
            guest_path: guest_path.into(),
            content: content.into(),
            mode,
            write_mode: GuestFileWriteMode::Replace,
        }
    }

    pub fn merge_toml(
        guest_path: impl Into<String>,
        content: impl Into<String>,
        mode: u32,
    ) -> Self {
        Self {
            guest_path: guest_path.into(),
            content: content.into(),
            mode,
            write_mode: GuestFileWriteMode::MergeToml,
        }
    }
}

/// Runtime gateway inputs supplied when constructing a [`GatewayBinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayContext {
    pub loopback_base_url: String,
    pub session_token: String,
    pub timezone: String,
    pub locale: String,
    pub country_code: String,
    pub status_file_path: String,
}

impl GatewayContext {
    pub fn new(
        loopback_base_url: impl Into<String>,
        session_token: impl Into<String>,
        timezone: impl Into<String>,
        locale: impl Into<String>,
        country_code: impl Into<String>,
    ) -> Self {
        Self {
            loopback_base_url: loopback_base_url.into(),
            session_token: session_token.into(),
            timezone: timezone.into(),
            locale: locale.into(),
            country_code: country_code.into(),
            status_file_path: NEUTRAL_STATUS_FILE_PATH.to_string(),
        }
    }

    pub fn with_status_file_path(mut self, status_file_path: impl Into<String>) -> Self {
        self.status_file_path = status_file_path.into();
        self
    }

    /// Returns `loopback_base_url` trimmed and without any trailing `/`.
    pub fn normalized_base_url(&self) -> &str {
        self.loopback_base_url.trim().trim_end_matches('/')
    }
}

/// Complete environment, unset, config-patch, and subprocess-scrub specification
/// needed to bind an agent CLI to the loopback gateway.
///
/// **Strict invariant**: `set_env` MUST NEVER contain any `BERTH_*` or
/// `AGS_BERTH_*` environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GatewayBinding {
    pub set_env: BTreeMap<String, String>,
    pub unset_env: Vec<String>,
    pub config_patches: Vec<GuestConfigFile>,
    pub subprocess_scrub_keys: Vec<String>,
}

impl GatewayBinding {
    /// Verifies the zero-`BERTH_*` / zero-`AGS_BERTH_*` invariant on `set_env`.
    pub fn assert_clean_env(&self) -> Result<(), String> {
        for key in self.set_env.keys() {
            if is_forbidden_berth_env_key(key) {
                return Err(format!(
                    "gateway binding violates zero-leak invariant: forbidden env key `{key}`"
                ));
            }
        }
        Ok(())
    }
}

/// Non-invasive per-CLI delivery of the neutral workstation prompt.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PromptInjection {
    pub cli_args: Vec<String>,
    pub guest_files: Vec<GuestConfigFile>,
}

/// Execution privilege tier for non-interactive `berth exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecMode {
    /// Inspect `/workspace` read-only with remote workstation access disabled.
    #[default]
    ReadOnly,
    /// Allow local edits inside `/workspace` with remote workstation access disabled.
    WorkspaceWrite,
    /// Full autonomy including writable `/workspace` and remote `workstation` commands.
    Full,
}

impl ExecMode {
    pub const fn read_only_workspace(self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    pub const fn workstation_enabled(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// Unified, agent-agnostic input to `berth exec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExecRequest {
    pub prompt: String,
    pub mode: ExecMode,
    pub resume_session_id: Option<String>,
    pub json_output: bool,
    pub attach_paths: Vec<String>,
    pub timeout_secs: u64,
    /// Verbatim passthrough arguments supplied by the user after `--`.
    pub raw_args: Vec<String>,
}

impl ExecRequest {
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            ..Self::default()
        }
    }
}

/// Compiled, ready-to-execute invocation plan returned by an [`AgentAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecPlan {
    pub argv: Vec<String>,
    pub stdin_payload: Option<String>,
    pub extra_env: BTreeMap<String, String>,
    pub read_only_workspace: bool,
    pub workstation_enabled: bool,
}

/// Structured output parsed from a completed non-interactive `exec` turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecResult {
    pub agent: String,
    pub session_id: Option<String>,
    pub answer: String,
    pub exit_code: i32,
    pub usage: Option<serde_json::Value>,
    pub raw_events: Vec<serde_json::Value>,
    /// Bounded diagnostic stderr output captured from the execution (omitted when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

/// Bounds diagnostic `stderr` captured from a non-interactive `exec` run to 8 KiB.
pub fn bounded_exec_stderr(stderr: &str) -> Option<String> {
    const MAX_EXEC_STDERR_BYTES: usize = 8 * 1024;
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_EXEC_STDERR_BYTES {
        return Some(trimmed.to_string());
    }
    let mut end = MAX_EXEC_STDERR_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}...[truncated]", &trimmed[..end]))
}

/// Read-only host workflow asset policy for an agent's state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WorkflowAssetSpec {
    pub ai_dir: &'static str,
    pub allowed_readonly_relpaths: &'static [&'static str],
    pub forbidden_secret_names: &'static [&'static str],
    pub hooks_require_explicit_approval: bool,
}

/// Guest session persistence backend kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionStoreKind {
    Jsonl,
    SqliteOnlineBackup,
}

/// Authoritative storage model for an agent's session transcripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionPersistenceMode {
    /// Host native store is authoritative; each guest launch receives an
    /// ephemeral phantom mount with continuous acknowledged write-back.
    HostAuthoritativePhantom,
    /// Guest persistent home disk is authoritative with exit-time mirror
    /// (used by Antigravity SQLite/protobuf store).
    GuestAuthoritativeMirror,
}

/// Default transcript size cap (16 MiB) for direct same-UUID host<->guest projection;
/// larger transcripts use a lazily cached compact fork on projection.
pub const DEFAULT_SAME_SID_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Session store layout, persistence mode, and structural JSON path-rewriting
/// specification for guest<->host sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SessionStoreSpec {
    pub kind: SessionStoreKind,
    pub persistence: SessionPersistenceMode,
    pub guest_root_relpath: &'static str,
    /// Top-level JSON keys rewritten between host workspace and `/workspace`.
    pub path_rewrite_json_keys: &'static [&'static str],
    /// Explicit nested JSON pointer paths (e.g. `&["payload", "cwd"]`) rewritten
    /// without recursing blindly into untrusted tool arguments.
    pub nested_workspace_paths: &'static [&'static [&'static str]],
    /// Top-level JSON `type` values stripped during projection and write-back
    /// (e.g. `&["session-owner"]` for Claude).
    pub strip_record_types: &'static [&'static str],
    /// Maximum host transcript size for direct same-UUID projection.
    pub same_sid_max_bytes: u64,
}

/// Single clean seam implemented once per supported agent CLI.
///
/// All methods are pure, deterministic, and side-effect-free so callers and
/// tests cross the exact same interface without filesystem or network I/O.
pub trait AgentAdapter: Send + Sync {
    /// Static metadata describing this agent CLI.
    fn spec(&self) -> &'static AgentSpec;

    /// Builds environment variables, unset keys, config patches, and subprocess
    /// scrub keys to bind this CLI to the loopback gateway cleanly.
    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding;

    /// Builds non-invasive CLI flags and/or guest files for the static neutral
    /// workstation prompt.
    fn prompt_injection(&self) -> PromptInjection;

    /// Compiles a unified [`ExecRequest`] into a concrete CLI [`ExecPlan`].
    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan;

    /// Parses raw stdout/stderr and exit status into a structured [`ExecResult`].
    fn parse_exec_output(&self, stdout: &str, stderr: &str, exit_code: i32) -> ExecResult;

    /// Parses raw stdout/stderr knowing whether structured JSON/stream-json
    /// output was requested. Defaults to [`Self::parse_exec_output`].
    fn parse_exec_output_for_mode(
        &self,
        stdout: &str,
        stderr: &str,
        exit_code: i32,
        json_output: bool,
    ) -> ExecResult {
        let _ = json_output;
        self.parse_exec_output(stdout, stderr, exit_code)
    }

    /// Declares read-only host workflow assets and forbidden secret filenames.
    fn workflow_assets(&self) -> WorkflowAssetSpec;

    /// Declares guest session store kind, relative root, and JSON path keys.
    fn session_store(&self) -> SessionStoreSpec;
}

/// Errors returned when validating and registering an [`AgentAdapter`] in an
/// [`AgentRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// The adapter's canonical `spec().id` is empty or whitespace-only.
    #[error("agent adapter canonical id must not be empty")]
    EmptyId,
    /// An adapter declared an empty or whitespace-only alias.
    #[error("agent adapter `{adapter_id}` declared an empty alias")]
    EmptyAlias { adapter_id: String },
    /// An adapter declared an alias that duplicates its own canonical id or
    /// another alias on the same adapter after normalization.
    #[error("agent adapter `{adapter_id}` declared duplicate identifier `{identifier}`")]
    DuplicateSelfIdentifier {
        adapter_id: String,
        identifier: String,
    },
    /// The adapter's canonical id or an alias collides with an existing
    /// adapter's canonical id or alias after normalization.
    #[error(
        "agent adapter `{adapter_id}` identifier `{identifier}` collides with existing adapter `{existing_adapter_id}`"
    )]
    IdentifierCollision {
        adapter_id: String,
        identifier: String,
        existing_adapter_id: String,
    },
}

fn normalize_identifier(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Registry resolving canonical agent names and aliases to [`AgentAdapter`]s.
///
/// Zero `match agent_name` exists anywhere: adding a new adapter requires only
/// registering an `Arc<dyn AgentAdapter>` in [`AgentRegistry::builtin`].
#[derive(Clone, Default)]
pub struct AgentRegistry {
    adapters: Vec<Arc<dyn AgentAdapter>>,
}

impl AgentRegistry {
    /// Creates an empty registry (useful for isolated tests or custom subsets).
    pub fn new() -> Self {
        Self {
            adapters: Vec::new(),
        }
    }

    /// Creates the default registry pre-populated with all built-in agents.
    pub fn builtin() -> Self {
        let mut registry = Self::new();
        for adapter in [
            Arc::new(ClaudeAdapter) as Arc<dyn AgentAdapter>,
            Arc::new(CodexAdapter),
            Arc::new(AgyAdapter),
            Arc::new(GrokAdapter),
        ] {
            registry
                .try_register(adapter)
                .expect("built-in agent adapters must have unique normalized ids and aliases");
        }
        registry
    }

    /// Validates normalized (trimmed ASCII-lowercase) identifiers and registers
    /// an adapter.
    ///
    /// Replacing an existing adapter with the same canonical `spec().id` is
    /// permitted only when none of the replacement's aliases collide with any
    /// other adapter's canonical id or aliases. Registering a new adapter whose
    /// canonical id or aliases collide with any existing adapter's canonical id
    /// or aliases is rejected without mutating the registry.
    pub fn try_register(&mut self, adapter: Arc<dyn AgentAdapter>) -> Result<(), RegistryError> {
        let spec = adapter.spec();
        let canonical_id = normalize_identifier(spec.id);
        if canonical_id.is_empty() {
            return Err(RegistryError::EmptyId);
        }

        let mut seen = BTreeSet::new();
        seen.insert(canonical_id.clone());

        let mut normalized_aliases = Vec::with_capacity(spec.aliases.len());
        for raw_alias in spec.aliases {
            let alias = normalize_identifier(raw_alias);
            if alias.is_empty() {
                return Err(RegistryError::EmptyAlias {
                    adapter_id: canonical_id,
                });
            }
            if !seen.insert(alias.clone()) {
                return Err(RegistryError::DuplicateSelfIdentifier {
                    adapter_id: canonical_id,
                    identifier: alias,
                });
            }
            normalized_aliases.push(alias);
        }

        let existing_idx = self
            .adapters
            .iter()
            .position(|a| normalize_identifier(a.spec().id) == canonical_id);

        for (idx, other) in self.adapters.iter().enumerate() {
            if Some(idx) == existing_idx {
                continue;
            }
            let other_spec = other.spec();
            let other_id = normalize_identifier(other_spec.id);
            let other_aliases: Vec<String> = other_spec
                .aliases
                .iter()
                .map(|alias| normalize_identifier(alias))
                .collect();

            if canonical_id == other_id || other_aliases.iter().any(|a| a == &canonical_id) {
                return Err(RegistryError::IdentifierCollision {
                    adapter_id: canonical_id.clone(),
                    identifier: canonical_id,
                    existing_adapter_id: other_id,
                });
            }

            for alias in &normalized_aliases {
                if alias == &other_id || other_aliases.iter().any(|a| a == alias) {
                    return Err(RegistryError::IdentifierCollision {
                        adapter_id: canonical_id,
                        identifier: alias.clone(),
                        existing_adapter_id: other_id,
                    });
                }
            }
        }

        if let Some(idx) = existing_idx {
            self.adapters[idx] = adapter;
        } else {
            self.adapters.push(adapter);
        }

        Ok(())
    }

    /// Registers an adapter using [`Self::try_register`], returning an error
    /// instead of panicking on invalid or colliding identifiers.
    pub fn register(&mut self, adapter: Arc<dyn AgentAdapter>) -> Result<(), RegistryError> {
        self.try_register(adapter)
    }

    /// Resolves an adapter by canonical ID or any declared alias (trimmed,
    /// ASCII case-insensitive).
    pub fn resolve(&self, name_or_alias: &str) -> Option<Arc<dyn AgentAdapter>> {
        let needle = name_or_alias.trim();
        if needle.is_empty() {
            return None;
        }
        self.adapters
            .iter()
            .find(|adapter| {
                let spec = adapter.spec();
                spec.id.trim().eq_ignore_ascii_case(needle)
                    || spec
                        .aliases
                        .iter()
                        .any(|alias| alias.trim().eq_ignore_ascii_case(needle))
            })
            .cloned()
    }

    /// Lists static specs for all registered adapters in registration order.
    pub fn list(&self) -> Vec<&'static AgentSpec> {
        self.adapters.iter().map(|a| a.spec()).collect()
    }
}

impl fmt::Debug for AgentRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.adapters.iter().map(|a| a.spec().id).collect();
        f.debug_struct("AgentRegistry")
            .field("adapters", &ids)
            .finish()
    }
}

/// Returns true if `key` is a forbidden `BERTH_*` or `AGS_BERTH_*` variable name
/// (ASCII case-insensitive).
pub fn is_forbidden_berth_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("BERTH_") || upper.starts_with("AGS_BERTH_")
}

/// Baseline neutral locale/timezone environment shared by all adapters.
pub fn base_gateway_env(ctx: &GatewayContext) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("TZ".to_string(), ctx.timezone.clone());
    env.insert("LANG".to_string(), ctx.locale.clone());
    env.insert("LC_ALL".to_string(), ctx.locale.clone());
    env.insert("LC_TIME".to_string(), ctx.locale.clone());
    env
}

/// Computes the sorted, deduplicated list of proxy, carrier, legacy Berth, and
/// other-provider credential environment keys to unset before launching an agent.
pub fn compute_unset_env(set_env: &BTreeMap<String, String>) -> Vec<String> {
    let mut unset: Vec<String> = PROXY_ENV_UNSET
        .iter()
        .chain(CARRIER_AND_LEGACY_ENV_UNSET.iter())
        .chain(ALL_PROVIDER_CREDENTIAL_ENVS.iter())
        .filter(|key| !set_env.contains_key(**key))
        .map(|key| (*key).to_string())
        .collect();
    unset.sort();
    unset.dedup();
    unset
}

pub(crate) fn trimmed_non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn prompt_to_stdin(prompt: &str) -> Option<String> {
    if prompt.is_empty() {
        None
    } else {
        Some(prompt.to_string())
    }
}

/// Escapes `raw` as a TOML basic string literal (including surrounding quotes).
pub(crate) fn toml_basic_string(raw: &str) -> String {
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// Parses a single JSON document/array or line-delimited JSONL events from
/// `stdout`, tolerating malformed lines and non-JSON noise without erroring.
pub(crate) fn parse_json_events(stdout: &str) -> Vec<serde_json::Value> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let mut events = Vec::new();
        push_json_value(&mut events, val);
        return events;
    }

    let mut events = Vec::new();
    for line in stdout.lines() {
        let line_trimmed = line.trim();
        if line_trimmed.is_empty()
            || (!line_trimmed.starts_with('{') && !line_trimmed.starts_with('['))
        {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line_trimmed) {
            push_json_value(&mut events, val);
        }
    }
    events
}

fn push_json_value(events: &mut Vec<serde_json::Value>, val: serde_json::Value) {
    match val {
        serde_json::Value::Array(items) => {
            for item in items {
                if item.is_object() {
                    events.push(item);
                }
            }
        }
        serde_json::Value::Object(_) => events.push(val),
        _ => {}
    }
}

pub(crate) fn first_non_empty_str<'a>(
    val: &'a serde_json::Value,
    keys: &[&str],
) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = val
            .get(*key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

/// Extracts human-readable text from a JSON string, an object with a `text`
/// field, or a content block array (`[{"type": "text", "text": "..."}]`).
pub(crate) fn extract_text_blocks(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        serde_json::Value::Array(items) => {
            let mut parts = Vec::new();
            for item in items {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() {
                        parts.push(s.to_string());
                    }
                    continue;
                }
                let kind = item.get("type").and_then(|v| v.as_str());
                let is_text_block = matches!(kind, None | Some("text" | "output_text" | "delta"));
                if is_text_block
                    && let Some(text) = item.get("text").and_then(|v| v.as_str())
                    && !text.is_empty()
                {
                    parts.push(text.to_string());
                }
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(""))
            }
        }
        serde_json::Value::Object(map) => map
            .get("text")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => None,
    }
}
