//! Capability-aware, read-only `WorkflowAssetProjector`.
//!
//! Reads ONLY an adapter's [`WorkflowAssetSpec`] (ZERO per-agent hardcoding!):
//! - Traverses allowlisted host paths with safe host-side symlink deref-copy:
//!   symlinks are followed ONLY when their canonical target stays strictly
//!   inside `$HOME` and outside all sensitive credential/system roots, with
//!   cycle detection and bounded recursion depth (`<= 12`). ZERO symlinks are
//!   ever transmitted into the VM (plain read-only `0444`/`0555` file bytes).
//! - Unconditionally blocks [`DEFAULT_FORBIDDEN_SECRET_NAMES`] and all
//!   adapter-declared `forbidden_secret_names`.
//! - Runs a fast compiled secret-pattern scanner (`sk-ant-`, `sk-proj-`, `ghp_`,
//!   `gho_`, `github_pat_`, `-----BEGIN .* PRIVATE KEY-----`, `AKIA...`, `xai-`)
//!   rejecting secret-bearing files with actionable diagnostics (never logging the
//!   secret value itself!).
//! - Packs Tier-1 workflow entrypoints (`CLAUDE.md`, `AGENTS.md`, `agents/*`,
//!   `hooks/*`, every `skills/<name>/SKILL.md`) BEFORE Tier-2 reference docs
//!   (breadth-first, smallest-first) so giant icon/asset trees never starve
//!   skill discovery.
//! - Flags hooks and executable scripts requiring explicit approval when
//!   `spec.hooks_require_explicit_approval` is enabled.
//! - Emits a deterministic, immutable [`ControlMessage::WorkflowAssetSync`] generation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use regex::Regex;
use serde_json::{Map, Value};

use berth_protocol::{ControlMessage, SyncedAssetFile};

use crate::agent_adapter::{
    DEFAULT_FORBIDDEN_SECRET_NAMES, WorkflowAssetSpec, is_forbidden_berth_env_key,
};
use crate::vm::backend::{VmError, sha256_bytes_hex};

/// Default per-asset file size limit (1 MiB).
pub const DEFAULT_MAX_ASSET_FILE_BYTES: usize = 1024 * 1024;
/// Default aggregate workflow asset payload budget (4 MiB).
pub const DEFAULT_MAX_TOTAL_ASSET_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of projected workflow files per generation.
pub const DEFAULT_MAX_ASSET_FILES: usize = 256;
/// Maximum directory recursion depth during host workflow asset traversal.
pub const MAX_ASSET_TRAVERSAL_DEPTH: usize = 12;
/// Maximum children scanned inside a single Tier-2 (non-entrypoint) skill
/// subdirectory so 12,000-icon asset folders never stall launch.
const MAX_TIER2_CHILDREN_PER_DIR: usize = 512;
/// Hard ceiling on raw `read_dir` entries inspected inside a single Tier-2 skill
/// subdirectory before stopping enumeration (avoids allocating 12,000 `PathBuf`s).
const MAX_TIER2_DIR_SCAN: usize = 2048;
/// Maximum Tier-2 nested subdirectories visited per individual skill so a deeply
/// nested skill tree can NEVER starve sibling skills, agents, or hooks out of the
/// global directory traversal budget.
const MAX_TIER2_DIRS_PER_SKILL: usize = 128;
/// Maximum total canonical directories visited per projection pass.
const MAX_VISITED_DIRS: usize = 4096;
/// Maximum host `~/.claude/settings.json` input size accepted for sanitization (256 KiB).
const MAX_SETTINGS_JSON_BYTES: usize = 256 * 1024;
/// Maximum serialized sanitized settings JSON size (64 KiB) so settings never
/// starve `workstation-mcp.json` or Tier-1 `SKILL.md` entries inside the 256 KiB frame.
const MAX_SANITIZED_SETTINGS_OUTPUT_BYTES: usize = 64 * 1024;

/// Guest-relative path (under `/home/dev`) for the sanitized Claude settings overlay.
///
/// Uses a separate neutral filename instead of `.claude/settings.json` because
/// deployed `gen-20261227-v870` `berth-guestd` creates writable `.claude/settings.json`
/// in `seed_guest_agent_home_defaults` prior to `WorkflowAssetSync` and refuses to
/// clobber unmanaged pre-existing files; Claude loads this file via `--settings`.
pub const GUEST_WORKSTATION_SETTINGS_RELPATH: &str = ".claude/workstation-settings.json";

/// Absolute session-private read-only guest path passed to Claude via `--settings`.
///
/// Points directly at the atomic `current` generation published by
/// `berth-guestd::apply_workflow_assets` inside this session's private
/// `/run/sys-state` mount namespace so concurrent sessions never clobber or
/// prune each other's settings and availability is guaranteed by the
/// `WorkflowAssetSync` completion fence without relying on best-effort
/// `/home/dev` projection.
pub const GUEST_WORKSTATION_SETTINGS_PATH: &str =
    "/run/sys-state/workflow/current/.claude/workstation-settings.json";

/// Guest-relative path (under `/home/dev`) for the composed Codex config.
pub const GUEST_CODEX_CONFIG_RELPATH: &str = ".codex/config.toml";

/// Default startup timeout (seconds) for host MCP servers bridged over SSH into Codex.
const DEFAULT_BRIDGED_MCP_STARTUP_TIMEOUT_SEC: f64 = 30.0;

/// Built-in Layer 2 guest Claude statusline script entrypoint (installed by
/// `images/agents-layer/agents-manifest.toml`).
const BUILTIN_CLAUDE_STATUSLINE_PATH: &str = "/opt/tools/statusline/claude.py";

/// Environment variable allowing users to opt out of default host hook projection.
pub const DISABLE_HOST_HOOKS_ENV: &str = "BERTH_DISABLE_HOST_HOOKS";

/// Environment variable allowing users to opt into preserving host `~/.claude/settings.json`
/// `"model"` inside `workstation-settings.json` (omitted by default to avoid pool account mismatch).
pub const PRESERVE_HOST_MODEL_ENV: &str = "BERTH_PRESERVE_HOST_MODEL";

/// Returns `true` unless `BERTH_DISABLE_HOST_HOOKS` is explicitly set to a truthy value.
pub fn host_hooks_enabled_from_env() -> bool {
    let Ok(raw) = std::env::var(DISABLE_HOST_HOOKS_ENV) else {
        return true;
    };
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Returns `true` ONLY when `BERTH_PRESERVE_HOST_MODEL=1` is literally set.
pub fn preserve_host_model_from_env() -> bool {
    std::env::var(PRESERVE_HOST_MODEL_ENV)
        .ok()
        .is_some_and(|v| v == "1")
}

/// Policy governing hook approval and size limits during workflow asset projection.
#[derive(Debug, Clone)]
pub struct AssetProjectionPolicy {
    /// Relative paths (under `ai_dir`, POSIX `/` separated) of explicitly approved hooks/scripts.
    pub approved_hook_paths: BTreeSet<String>,
    /// When `true`, approves all hook/executable scripts without per-path allowlisting.
    pub allow_all_hooks: bool,
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
    pub max_files: usize,
}

impl Default for AssetProjectionPolicy {
    fn default() -> Self {
        Self {
            approved_hook_paths: BTreeSet::new(),
            allow_all_hooks: false,
            max_file_bytes: DEFAULT_MAX_ASSET_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_ASSET_BYTES,
            max_files: DEFAULT_MAX_ASSET_FILES,
        }
    }
}

/// Categorized diagnostic explaining why a host file was rejected from projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetDiagnosticKind {
    SymlinkEscape,
    ForbiddenSecretFile,
    EmbeddedSecret,
    UnapprovedHook,
    IncompatibleRuntime,
    SizeLimitExceeded,
    InvalidPath,
}

/// Actionable per-file diagnostic emitted by [`WorkflowAssetProjector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetDiagnostic {
    pub kind: AssetDiagnosticKind,
    pub rel_path: String,
    pub message: String,
}

/// Structured output of [`WorkflowAssetProjector::project`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetProjectionReport {
    pub sync_message: ControlMessage,
    pub projected_files: Vec<SyncedAssetFile>,
    pub diagnostics: Vec<AssetDiagnostic>,
    pub missing_allowlisted: Vec<String>,
}

impl AssetProjectionReport {
    /// Returns `true` if any security-critical rejection occurred (symlink escape,
    /// forbidden credential filename, or embedded secret material).
    pub fn has_security_rejections(&self) -> bool {
        self.diagnostics.iter().any(|d| {
            matches!(
                d.kind,
                AssetDiagnosticKind::SymlinkEscape
                    | AssetDiagnosticKind::ForbiddenSecretFile
                    | AssetDiagnosticKind::EmbeddedSecret
            )
        })
    }

    /// Returns `true` if any unapproved hook/executable script diagnostic was recorded.
    pub fn has_unapproved_hooks(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.kind == AssetDiagnosticKind::UnapprovedHook)
    }
}

/// Stateless, capability-driven workflow asset projector.
#[derive(Debug, Clone, Default)]
pub struct WorkflowAssetProjector {
    policy: AssetProjectionPolicy,
}

impl WorkflowAssetProjector {
    pub fn new(policy: AssetProjectionPolicy) -> Self {
        Self { policy }
    }

    /// Scans allowlisted host paths declared in `spec`, safely deref-copying
    /// inside-`$HOME` non-sensitive symlinks while rejecting escaping symlinks,
    /// forbidden secret filenames, embedded secrets, and unapproved hooks, and
    /// emits an immutable [`ControlMessage::WorkflowAssetSync`] payload packed
    /// in strict Tier-1 -> Tier-2 priority order.
    pub fn project(
        &self,
        host_home: &Path,
        spec: &WorkflowAssetSpec,
        session_id: &str,
        generation: u64,
    ) -> Result<AssetProjectionReport, VmError> {
        let mut projected_files = Vec::new();
        let mut diagnostics = Vec::new();
        let mut missing_allowlisted = Vec::new();
        let mut total_bytes = 0usize;

        let ai_dir_rel = normalize_safe_relpath(spec.ai_dir)?;
        let ai_root_raw = match spec.ai_dir {
            ".claude" => {
                crate::vm::host_session_store::resolve_native_provider_home("claude", host_home)
            }
            ".codex" => {
                crate::vm::host_session_store::resolve_native_provider_home("codex", host_home)
            }
            ".grok" => {
                crate::vm::host_session_store::resolve_native_provider_home("grok", host_home)
            }
            _ => host_home.join(&ai_dir_rel),
        };
        // R8 P2-06: Strip any trailing path separators (e.g. `CODEX_HOME=$HOME/link/`)
        // via `Path::components()` so Unix `symlink_metadata` inspects the link
        // itself instead of dereferencing it and returning `NotFound`!
        let ai_root: PathBuf = ai_root_raw.components().collect();

        let root_meta = match fs::symlink_metadata(&ai_root) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // R7 P2-04 / R8 P2-06: Distinguish a genuinely absent provider home
                // from a relocated provider home that IS or sits beneath a
                // dangling/unresolvable symlink (starting at `ai_root` itself!).
                let mut dangling_ancestor: Option<PathBuf> = None;
                let mut anc = Some(ai_root.as_path());
                while let Some(dir) = anc {
                    if let Ok(m) = fs::symlink_metadata(dir)
                        && m.file_type().is_symlink()
                        && fs::metadata(dir).is_err()
                    {
                        dangling_ancestor = Some(dir.to_path_buf());
                        break;
                    }
                    anc = dir.parent();
                }
                let is_truncated = if let Some(broken) = dangling_ancestor {
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::SymlinkEscape,
                        rel_path: spec.ai_dir.to_string(),
                        message: format!(
                            "provider home '{}' has dangling symlink ancestor '{}'; withholding guest pruning",
                            ai_root.display(),
                            broken.display()
                        ),
                    });
                    true
                } else {
                    false
                };
                let sync_message = ControlMessage::WorkflowAssetSync {
                    session_id: session_id.to_string(),
                    generation,
                    files: Vec::new(),
                    truncated: Some(is_truncated),
                };
                return Ok(AssetProjectionReport {
                    sync_message,
                    projected_files,
                    diagnostics,
                    missing_allowlisted: spec
                        .allowed_readonly_relpaths
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                });
            }
            Err(e) => return Err(e.into()),
        };

        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::SymlinkEscape,
                rel_path: spec.ai_dir.to_string(),
                message: format!(
                    "agent config directory '{}' is a symlink or non-directory; refusing projection",
                    ai_root.display()
                ),
            });
            let sync_message = ControlMessage::WorkflowAssetSync {
                session_id: session_id.to_string(),
                generation,
                files: Vec::new(),
                // R5 P2-06: Mark scan truncated so guest NEVER prunes previously
                // managed skills when `ai_root` is a refused symlink or non-dir!
                truncated: Some(true),
            };
            return Ok(AssetProjectionReport {
                sync_message,
                projected_files,
                diagnostics,
                missing_allowlisted,
            });
        }

        let canon_home = fs::canonicalize(host_home).ok();
        let canon_ai_root = fs::canonicalize(&ai_root).ok();
        let mut candidates = Vec::new();
        let mut visited_dir_stack = BTreeSet::new();
        if let Some(ref canon_ai) = canon_ai_root {
            visited_dir_stack.insert(canon_ai.clone());
        }
        let mut total_visited_dirs = 0usize;
        let mut tier2_dirs_per_skill: BTreeMap<String, usize> = BTreeMap::new();
        let mut incomplete_scan = false;

        for raw_rel in spec.allowed_readonly_relpaths {
            let rel_path = match normalize_safe_relpath(raw_rel) {
                Ok(p) => p,
                Err(err) => {
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::InvalidPath,
                        rel_path: (*raw_rel).to_string(),
                        message: err.to_string(),
                    });
                    continue;
                }
            };

            let rel_posix = path_to_posix(&rel_path);
            let target = ai_root.join(&rel_path);

            // R6 P2-04: Validate intermediate parent components FIRST (before
            // checking leaf `symlink_metadata(&target)`) so a broken/dangling
            // intermediate symlink (e.g. `.gemini/antigravity-cli` -> missing
            // target causing `skills` to return `NotFound`) STILL marks
            // `incomplete_scan = true` (`truncated = true`) and withholds guest
            // pruning!
            let mut cur = ai_root.clone();
            let mut walked = PathBuf::new();
            let mut via_symlink = false;
            let mut escaped_parent = false;
            let comps: Vec<PathBuf> = rel_path
                .components()
                .filter_map(|c| match c {
                    Component::Normal(p) => Some(PathBuf::from(p)),
                    _ => None,
                })
                .collect();
            for part in comps.iter().take(comps.len().saturating_sub(1)) {
                cur.push(part);
                walked.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_symlink() => {
                        match resolve_safe_symlink_target(
                            canon_home.as_deref(),
                            &cur,
                            &path_to_posix(&walked),
                            spec.forbidden_secret_names,
                        ) {
                            Ok(canon_dir) => {
                                cur = canon_dir;
                                via_symlink = true;
                            }
                            Err(diag) => {
                                if diag.message.contains("unresolvable or broken symlink") {
                                    incomplete_scan = true;
                                }
                                diagnostics.push(diag);
                                escaped_parent = true;
                                break;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        incomplete_scan = true;
                        diagnostics.push(AssetDiagnostic {
                            kind: AssetDiagnosticKind::InvalidPath,
                            rel_path: path_to_posix(&walked),
                            message: format!("skipped unreadable workflow parent directory: {e}"),
                        });
                        escaped_parent = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            if escaped_parent {
                continue;
            }
            let leaf_host_path = if via_symlink {
                if let Some(last) = comps.last() {
                    cur.join(last)
                } else {
                    cur
                }
            } else {
                target
            };

            match fs::symlink_metadata(&leaf_host_path) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing_allowlisted.push(rel_posix);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    incomplete_scan = true;
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::InvalidPath,
                        rel_path: rel_posix,
                        message: format!("skipped unreadable workflow entry: {e}"),
                    });
                    continue;
                }
                Err(e) => return Err(e.into()),
            }

            self.discover_entry(
                &leaf_host_path,
                &rel_path,
                canon_home.as_deref(),
                spec,
                via_symlink,
                0,
                &mut visited_dir_stack,
                &mut total_visited_dirs,
                &mut tier2_dirs_per_skill,
                &mut incomplete_scan,
                &mut candidates,
                &mut diagnostics,
            )?;
        }

        // Priority-tiered packing:
        // Tier 1: CLAUDE.md/AGENTS.md (1), hooks/* & agents/* (2), EVERY skills/<name>/SKILL.md (3).
        // Tier 2: remaining skill docs/references/scripts (4), packed breadth-first then smallest-first.
        candidates.sort_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| a.depth.cmp(&b.depth))
                .then_with(|| a.file_len.cmp(&b.file_len))
                .then_with(|| a.rel_posix.cmp(&b.rel_posix))
        });

        for cand in candidates {
            if cand.file_len > self.policy.max_file_bytes as u64 {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::SizeLimitExceeded,
                    rel_path: cand.rel_posix,
                    message: format!(
                        "workflow asset exceeds max_file_bytes ({})",
                        self.policy.max_file_bytes
                    ),
                });
                continue;
            }

            if projected_files.len() >= self.policy.max_files {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::SizeLimitExceeded,
                    rel_path: cand.rel_posix,
                    message: format!(
                        "exceeded maximum workflow asset file count ({})",
                        self.policy.max_files
                    ),
                });
                continue;
            }

            let (mut bytes, is_executable) = match &cand.read_source {
                CandidateReadSource::AiRootRel => {
                    match read_file_nofollow(&ai_root, &cand.rel_path, self.policy.max_file_bytes) {
                        Ok(data) => data,
                        Err(NoFollowReadError::Symlink) => {
                            // R9 P2-08: A concurrent swap to a symlink during read
                            // makes this generation incomplete — mark `incomplete_scan`
                            // so stale-file pruning is withheld!
                            incomplete_scan = true;
                            diagnostics.push(AssetDiagnostic {
                                kind: AssetDiagnosticKind::SymlinkEscape,
                                rel_path: cand.rel_posix,
                                message: "O_NOFOLLOW rejected symlink during workflow asset read"
                                    .to_string(),
                            });
                            continue;
                        }
                        Err(NoFollowReadError::TooLarge(max)) => {
                            diagnostics.push(AssetDiagnostic {
                                kind: AssetDiagnosticKind::SizeLimitExceeded,
                                rel_path: cand.rel_posix,
                                message: format!("workflow asset exceeds max_file_bytes ({max})"),
                            });
                            continue;
                        }
                        Err(NoFollowReadError::Io(e))
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                            ) =>
                        {
                            incomplete_scan = true;
                            diagnostics.push(AssetDiagnostic {
                                kind: AssetDiagnosticKind::InvalidPath,
                                rel_path: cand.rel_posix,
                                message: format!("skipped unreadable workflow asset: {e}"),
                            });
                            continue;
                        }
                        Err(NoFollowReadError::Io(e)) => return Err(e.into()),
                    }
                }
                CandidateReadSource::CanonicalFile(canon_file) => {
                    match read_canonical_file_nofollow(canon_file, self.policy.max_file_bytes) {
                        Ok(data) => data,
                        Err(NoFollowReadError::Symlink) => {
                            incomplete_scan = true;
                            diagnostics.push(AssetDiagnostic {
                                kind: AssetDiagnosticKind::SymlinkEscape,
                                rel_path: cand.rel_posix,
                                message:
                                    "O_NOFOLLOW rejected changed symlink target during workflow asset read"
                                        .to_string(),
                            });
                            continue;
                        }
                        Err(NoFollowReadError::TooLarge(max)) => {
                            diagnostics.push(AssetDiagnostic {
                                kind: AssetDiagnosticKind::SizeLimitExceeded,
                                rel_path: cand.rel_posix,
                                message: format!("workflow asset exceeds max_file_bytes ({max})"),
                            });
                            continue;
                        }
                        Err(NoFollowReadError::Io(e))
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                            ) =>
                        {
                            incomplete_scan = true;
                            diagnostics.push(AssetDiagnostic {
                                kind: AssetDiagnosticKind::InvalidPath,
                                rel_path: cand.rel_posix,
                                message: format!("skipped unreadable workflow asset: {e}"),
                            });
                            continue;
                        }
                        Err(NoFollowReadError::Io(e)) => return Err(e.into()),
                    }
                }
            };

            if let Some(secret_kind) = scan_for_secret_pattern(&bytes) {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::EmbeddedSecret,
                    rel_path: cand.rel_posix,
                    message: format!(
                        "detected embedded secret pattern ({secret_kind}); remove secret material before syncing workflow assets"
                    ),
                });
                continue;
            }

            let in_hooks_dir = is_in_hooks_dir(&cand.rel_posix);
            if in_hooks_dir
                && let Err(reason) = is_guest_compatible_hook_file(&cand.rel_posix, &bytes)
            {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::IncompatibleRuntime,
                    rel_path: cand.rel_posix,
                    message: format!("skipped hook script with {reason} unavailable in Micro-VM"),
                });
                continue;
            }

            let is_hook_candidate = is_hook_or_script_path(&cand.rel_posix, is_executable);
            if spec.hooks_require_explicit_approval
                && is_hook_candidate
                && !self.policy.allow_all_hooks
                && !self.policy.approved_hook_paths.contains(&cand.rel_posix)
            {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::UnapprovedHook,
                    rel_path: cand.rel_posix.clone(),
                    message: format!(
                        "hook or executable script '{}' requires explicit user approval before projecting into the Micro-VM",
                        cand.rel_posix
                    ),
                });
                continue;
            }

            // Rewrite literal host `$HOME/<ai_dir>` and any relocated `<ai_root>` paths
            // inside projected UTF-8 hook/script files so host hooks execute cleanly
            // against `/home/dev/<ai_dir>` in-VM.
            if is_hook_candidate && let Ok(text) = std::str::from_utf8(&bytes) {
                let rewritten = rewrite_host_agent_dir_paths_with_root(
                    text,
                    spec.ai_dir,
                    host_home,
                    canon_home.as_deref(),
                    Some(&ai_root),
                    canon_ai_root.as_deref(),
                );
                if rewritten != text {
                    bytes = rewritten.into_bytes();
                }
            }

            if in_hooks_dir
                && let Ok(text) = std::str::from_utf8(&bytes)
                && contains_host_path_leak(text, host_home, canon_home.as_deref())
            {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::IncompatibleRuntime,
                    rel_path: cand.rel_posix,
                    message:
                        "skipped hook script referencing host-only paths unavailable in Micro-VM"
                            .to_string(),
                });
                continue;
            }

            if total_bytes.saturating_add(bytes.len()) > self.policy.max_total_bytes {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::SizeLimitExceeded,
                    rel_path: cand.rel_posix,
                    message: format!(
                        "aggregate workflow asset size exceeds max_total_bytes ({})",
                        self.policy.max_total_bytes
                    ),
                });
                continue;
            }

            total_bytes += bytes.len();
            let mode = if is_executable || is_hook_script_executable_in_vm(&cand.rel_posix, &bytes)
            {
                0o555
            } else {
                0o444
            };
            projected_files.push(SyncedAssetFile {
                rel_path: cand.rel_posix,
                sha256_hex: sha256_bytes_hex(&bytes),
                mode: Some(mode),
                data_b64: BASE64.encode(&bytes),
            });
        }

        projected_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let truncated = incomplete_scan
            || diagnostics
                .iter()
                .any(|d| d.kind == AssetDiagnosticKind::SizeLimitExceeded);
        let sync_message = ControlMessage::WorkflowAssetSync {
            session_id: session_id.to_string(),
            generation,
            files: projected_files.clone(),
            truncated: Some(truncated),
        };

        Ok(AssetProjectionReport {
            sync_message,
            projected_files,
            diagnostics,
            missing_allowlisted,
        })
    }

    /// Strict projection mode: fails closed with [`VmError::AssetRejected`] if
    /// ANY security rejection (symlink escape, forbidden secret file, embedded
    /// secret) is encountered.
    pub fn project_strict(
        &self,
        host_home: &Path,
        spec: &WorkflowAssetSpec,
        session_id: &str,
        generation: u64,
    ) -> Result<AssetProjectionReport, VmError> {
        let report = self.project(host_home, spec, session_id, generation)?;
        if let Some(first) = report.diagnostics.iter().find(|d| {
            matches!(
                d.kind,
                AssetDiagnosticKind::SymlinkEscape
                    | AssetDiagnosticKind::ForbiddenSecretFile
                    | AssetDiagnosticKind::EmbeddedSecret
            )
        }) {
            return Err(VmError::AssetRejected(format!(
                "{}: {} ({:?})",
                first.rel_path, first.message, first.kind
            )));
        }
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn discover_entry(
        &self,
        host_path: &Path,
        rel_path: &Path,
        canon_home: Option<&Path>,
        spec: &WorkflowAssetSpec,
        via_symlink: bool,
        depth: usize,
        visited_dir_stack: &mut BTreeSet<PathBuf>,
        total_visited_dirs: &mut usize,
        tier2_dirs_per_skill: &mut BTreeMap<String, usize>,
        incomplete_scan: &mut bool,
        candidates: &mut Vec<CandidateAssetFile>,
        diagnostics: &mut Vec<AssetDiagnostic>,
    ) -> Result<(), VmError> {
        let rel_posix = path_to_posix(rel_path);

        if let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) {
            if is_forbidden_secret_filename(name, spec.forbidden_secret_names)
                || is_forbidden_guestd_credential_dir_name(name)
            {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::ForbiddenSecretFile,
                    rel_path: rel_posix,
                    message: format!(
                        "blocked forbidden credential path '{name}' from read-only workflow asset sync"
                    ),
                });
                return Ok(());
            }
            // Skip nested hidden metadata/trash/VCS/build/virtualenv/bloat directories
            // and files so deleted trash or dependency trees never pollute `/home/dev`
            // or consume the control frame budget. Checked AFTER secret diagnostics so
            // forbidden credential files are always audited and reported.
            let comp_depth = rel_path.components().count();
            if comp_depth > 1 && is_junk_asset_entry_name(name, comp_depth) {
                return Ok(());
            }
        }

        // Skip entries whose projected POSIX path would be rejected by deployed
        // `berth-guestd::validate_workflow_rel_path` (e.g., literal `\` in a Unix
        // filename, NUL byte, or invalid segment) so one stray filename never
        // causes atomic rejection of the entire workflow sync batch.
        if !is_valid_guest_workflow_rel_posix(&rel_posix) {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::InvalidPath,
                rel_path: rel_posix,
                message: "skipped guest-incompatible workflow entry path".to_string(),
            });
            return Ok(());
        }

        let meta = match fs::symlink_metadata(host_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Top-level missing allowlisted paths already returned before
                // `collect_entry`, so `NotFound` here indicates a transient child
                // disappearance during traversal — withhold guest pruning!
                *incomplete_scan = true;
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                *incomplete_scan = true;
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::InvalidPath,
                    rel_path: rel_posix,
                    message: format!("skipped unreadable workflow entry: {e}"),
                });
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };

        let (effective_host_path, effective_meta, effective_via_symlink) =
            if meta.file_type().is_symlink() {
                let canon_target = match resolve_safe_symlink_target(
                    canon_home,
                    host_path,
                    &rel_posix,
                    spec.forbidden_secret_names,
                ) {
                    Ok(p) => p,
                    Err(diag) => {
                        if diag.message.contains("unresolvable or broken symlink") {
                            *incomplete_scan = true;
                        }
                        diagnostics.push(diag);
                        return Ok(());
                    }
                };
                let target_meta = match fs::symlink_metadata(&canon_target) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        *incomplete_scan = true;
                        return Ok(());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        *incomplete_scan = true;
                        diagnostics.push(AssetDiagnostic {
                            kind: AssetDiagnosticKind::InvalidPath,
                            rel_path: rel_posix,
                            message: format!("skipped unreadable symlink target: {e}"),
                        });
                        return Ok(());
                    }
                    Err(e) => return Err(e.into()),
                };
                (canon_target, target_meta, true)
            } else {
                (host_path.to_path_buf(), meta, via_symlink)
            };

        if effective_meta.is_dir() {
            if depth >= MAX_ASSET_TRAVERSAL_DEPTH || *total_visited_dirs >= MAX_VISITED_DIRS {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::SizeLimitExceeded,
                    rel_path: rel_posix,
                    message: "directory traversal budget exceeded during workflow asset projection"
                        .to_string(),
                });
                return Ok(());
            }
            if let Some(skill_key) = nested_tier2_skill_key(&rel_posix) {
                let count = tier2_dirs_per_skill.entry(skill_key).or_insert(0);
                if *count >= MAX_TIER2_DIRS_PER_SKILL {
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::SizeLimitExceeded,
                        rel_path: rel_posix,
                        message: "nested skill subdirectory cap exceeded during workflow asset projection"
                            .to_string(),
                    });
                    return Ok(());
                }
                *count += 1;
            }
            let Ok(canon_dir) = fs::canonicalize(&effective_host_path) else {
                *incomplete_scan = true;
                return Ok(());
            };
            if effective_via_symlink
                && let Err(diag) = validate_safe_canonical_target(
                    canon_home,
                    &canon_dir,
                    &rel_posix,
                    spec.forbidden_secret_names,
                    false,
                )
            {
                diagnostics.push(diag);
                return Ok(());
            }
            if !visited_dir_stack.insert(canon_dir.clone()) {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::SymlinkEscape,
                    rel_path: rel_posix,
                    message: "detected cyclic symlink directory during workflow asset projection"
                        .to_string(),
                });
                return Ok(());
            }
            *total_visited_dirs += 1;

            // Bound enumeration memory and fanout inside deep Tier-2 skill asset
            // subdirectories (e.g. `skills/ppt-master/assets/icons/` with 12,000 SVGs)
            // DURING `read_dir` while NEVER capping top-level `skills/*`, `agents/*`,
            // or `hooks/*` directories.
            let is_tier2_skill_subdir = is_nested_tier2_skill_dir(&rel_posix);
            let mut tier2_children_truncated = false;
            let children: Vec<(PathBuf, PathBuf)> = match fs::read_dir(&effective_host_path) {
                Ok(rd) if is_tier2_skill_subdir => {
                    let mut bounded: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
                    let mut scanned = 0usize;
                    for entry_res in rd {
                        let Ok(entry) = entry_res else {
                            *incomplete_scan = true;
                            continue;
                        };
                        scanned += 1;
                        if scanned > MAX_TIER2_DIR_SCAN {
                            tier2_children_truncated = true;
                            break;
                        }
                        let fname = entry.file_name();
                        let item = (rel_path.join(&fname), effective_host_path.join(fname));
                        bounded.insert(item);
                        if bounded.len() > MAX_TIER2_CHILDREN_PER_DIR {
                            bounded.pop_last();
                            tier2_children_truncated = true;
                        }
                    }
                    if tier2_children_truncated {
                        diagnostics.push(AssetDiagnostic {
                            kind: AssetDiagnosticKind::SizeLimitExceeded,
                            rel_path: rel_posix.clone(),
                            message: "nested skill directory child cap exceeded during workflow asset projection"
                                .to_string(),
                        });
                    }
                    bounded
                        .into_iter()
                        .map(|(child_rel, child_host)| (child_host, child_rel))
                        .collect()
                }
                Ok(rd) => {
                    let mut all: Vec<(PathBuf, PathBuf)> = Vec::new();
                    for entry_res in rd {
                        match entry_res {
                            Ok(x) => {
                                let fname = x.file_name();
                                all.push((effective_host_path.join(&fname), rel_path.join(fname)));
                            }
                            Err(_) => {
                                *incomplete_scan = true;
                            }
                        }
                    }
                    all.sort_by(|a, b| a.1.cmp(&b.1));
                    all
                }
                Err(_) => {
                    *incomplete_scan = true;
                    visited_dir_stack.remove(&canon_dir);
                    return Ok(());
                }
            };
            for (child_host, child_rel) in children {
                self.discover_entry(
                    &child_host,
                    &child_rel,
                    canon_home,
                    spec,
                    effective_via_symlink,
                    depth + 1,
                    visited_dir_stack,
                    total_visited_dirs,
                    tier2_dirs_per_skill,
                    incomplete_scan,
                    candidates,
                    diagnostics,
                )?;
            }

            visited_dir_stack.remove(&canon_dir);
            return Ok(());
        }

        if !effective_meta.is_file() {
            return Ok(());
        }

        if is_forbidden_guestd_credential_relpath(rel_path) {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::ForbiddenSecretFile,
                rel_path: rel_posix,
                message: "blocked forbidden credential filename or extension from read-only workflow asset sync"
                    .to_string(),
            });
            return Ok(());
        }

        let read_source = if effective_via_symlink {
            let Ok(canon_file) = fs::canonicalize(&effective_host_path) else {
                *incomplete_scan = true;
                return Ok(());
            };
            if let Err(diag) = validate_safe_canonical_target(
                canon_home,
                &canon_file,
                &rel_posix,
                spec.forbidden_secret_names,
                true,
            ) {
                diagnostics.push(diag);
                return Ok(());
            }
            CandidateReadSource::CanonicalFile(canon_file)
        } else {
            CandidateReadSource::AiRootRel
        };

        let tier = workflow_asset_priority_tier(&rel_posix);
        let rel_depth = rel_posix.matches('/').count();
        candidates.push(CandidateAssetFile {
            rel_posix,
            rel_path: rel_path.to_path_buf(),
            read_source,
            tier,
            depth: rel_depth,
            file_len: effective_meta.len(),
        });
        Ok(())
    }
}

enum CandidateReadSource {
    AiRootRel,
    CanonicalFile(PathBuf),
}

struct CandidateAssetFile {
    rel_posix: String,
    rel_path: PathBuf,
    read_source: CandidateReadSource,
    tier: u8,
    depth: usize,
    file_len: u64,
}

fn is_junk_asset_entry_name(name: &str, component_depth: usize) -> bool {
    if matches!(
        name,
        ".trash" | ".git" | "node_modules" | "__pycache__" | ".venv" | ".DS_Store"
    ) || name.starts_with('.')
    {
        return true;
    }
    // Generic non-dot build/env directory names are only skipped strictly inside
    // an individual skill/subdir (depth > 2, e.g. `skills/<name>/build`), never
    // when a top-level skill itself is named `skills/build`, `skills/dist`, etc.
    component_depth > 2 && matches!(name, "venv" | "target" | "dist" | "build")
}

/// Returns `Some("<skill_name>")` for subdirectories strictly inside a skill
/// directory (depth >= 2 under `skills/`, e.g. `skills/ppt-master/assets/icons`),
/// and `None` for `skills` itself or `skills/<name>` (where `SKILL.md` lives).
fn nested_tier2_skill_key(rel_posix: &str) -> Option<String> {
    let lower = rel_posix.to_ascii_lowercase();
    let rest = lower.strip_prefix("skills/")?;
    let (skill_name, _) = rest.split_once('/')?;
    (!skill_name.is_empty()).then(|| skill_name.to_string())
}

fn is_nested_tier2_skill_dir(rel_posix: &str) -> bool {
    nested_tier2_skill_key(rel_posix).is_some()
}

/// Priority tier for workflow assets:
/// - 1: `CLAUDE.md` / `AGENTS.md`
/// - 2: `hooks/*`, `agents/*`
/// - 3: EVERY `skills/<name>/SKILL.md`
/// - 4: Tier-2 skill references/scripts/templates
pub fn workflow_asset_priority_tier(rel_posix: &str) -> u8 {
    let lower = rel_posix.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix(".claude/")
        .or_else(|| lower.strip_prefix(".codex/"))
        .or_else(|| lower.strip_prefix(".gemini/"))
        .or_else(|| lower.strip_prefix(".grok/"))
        .unwrap_or(&lower);
    if stripped == "claude.md" || stripped == "agents.md" {
        1
    } else if stripped.starts_with("hooks/")
        || stripped.starts_with("agents/")
        || stripped.starts_with("rules/")
    {
        2
    } else if stripped == "skill.md" || stripped.ends_with("/skill.md") {
        3
    } else {
        4
    }
}

fn resolve_safe_symlink_target(
    canon_home: Option<&Path>,
    symlink_path: &Path,
    rel_posix: &str,
    adapter_forbidden: &[&str],
) -> Result<PathBuf, AssetDiagnostic> {
    let canon_target = fs::canonicalize(symlink_path).map_err(|_| AssetDiagnostic {
        kind: AssetDiagnosticKind::SymlinkEscape,
        rel_path: rel_posix.to_string(),
        message: "refusing unresolvable or broken symlink while projecting workflow assets"
            .to_string(),
    })?;
    let is_file = fs::symlink_metadata(&canon_target)
        .map(|m| m.is_file())
        .unwrap_or(true);
    validate_safe_canonical_target(
        canon_home,
        &canon_target,
        rel_posix,
        adapter_forbidden,
        is_file,
    )?;
    Ok(canon_target)
}

fn validate_safe_canonical_target(
    canon_home: Option<&Path>,
    canon_target: &Path,
    rel_posix: &str,
    adapter_forbidden: &[&str],
    is_file: bool,
) -> Result<(), AssetDiagnostic> {
    let Some(home) = canon_home else {
        return Err(AssetDiagnostic {
            kind: AssetDiagnosticKind::SymlinkEscape,
            rel_path: rel_posix.to_string(),
            message: "host home directory could not be canonicalized; refusing symlink dereference"
                .to_string(),
        });
    };
    let Ok(rel_from_home) = canon_target.strip_prefix(home) else {
        return Err(AssetDiagnostic {
            kind: AssetDiagnosticKind::SymlinkEscape,
            rel_path: rel_posix.to_string(),
            message: "symlink resolves outside host home directory; refusing projection"
                .to_string(),
        });
    };
    if rel_from_home.as_os_str().is_empty() {
        return Err(AssetDiagnostic {
            kind: AssetDiagnosticKind::SymlinkEscape,
            rel_path: rel_posix.to_string(),
            message: "symlink resolves directly to host home root; refusing projection".to_string(),
        });
    }
    if is_forbidden_sensitive_home_relpath(rel_from_home, adapter_forbidden, is_file) {
        return Err(AssetDiagnostic {
            kind: AssetDiagnosticKind::SymlinkEscape,
            rel_path: rel_posix.to_string(),
            message: "symlink resolves into a forbidden sensitive path; refusing projection"
                .to_string(),
        });
    }
    Ok(())
}

const FORBIDDEN_CREDENTIAL_FILENAMES: &[&str] = &[
    ".env",
    "credentials",
    "credentials.json",
    ".credentials.json",
    "credentials.yaml",
    "credentials.yml",
    "credentials.toml",
    "auth.json",
    "oauth.json",
    "token",
    "token.json",
    "tokens.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.toml",
    "secret.txt",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".dockercfg",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    "kubeconfig",
    "cookies.txt",
    "cookies.sqlite",
    "vault.key",
    "master.key",
    "private.key",
    "privkey.pem",
    "service-account.json",
    "gcloud_credentials.json",
    "aws_credentials",
];

const FORBIDDEN_CREDENTIAL_EXTS: &[&str] = &[
    "pem",
    "key",
    "p12",
    "pfx",
    "jks",
    "keystore",
    "kdbx",
    "ppk",
    "age",
    "gpg",
    "asc",
    "secret",
    "token",
    "cred",
    "credentials",
    "env",
];

fn is_forbidden_credential_leaf(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_CREDENTIAL_FILENAMES.contains(&lower.as_str())
        || lower.starts_with(".env.")
        || lower.ends_with(".env")
        || lower.starts_with("id_rsa.")
        || lower.starts_with("id_ed25519.")
        || lower.contains("credentials")
        || lower.contains("secret")
    {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| FORBIDDEN_CREDENTIAL_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn is_forbidden_guestd_credential_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker" | ".password-store"
    )
}

/// Mirrors `berth-guestd`'s `is_forbidden_credential_path` check so no single
/// credential-like filename or extension inside a host skill tree can trigger a
/// whole-batch `WorkflowAssetRejected` failure inside `gen-20261227-v870`.
fn is_forbidden_guestd_credential_relpath(rel_path: &Path) -> bool {
    for comp in rel_path.components() {
        let Component::Normal(os) = comp else {
            return true;
        };
        if is_forbidden_guestd_credential_dir_name(&os.to_string_lossy()) {
            return true;
        }
    }
    is_forbidden_credential_leaf(rel_path)
}

fn is_forbidden_sensitive_home_relpath(
    rel_from_home: &Path,
    adapter_forbidden: &[&str],
    is_file: bool,
) -> bool {
    const FORBIDDEN_ANY_SEGMENT: &[&str] = &[
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".azure",
        ".gcloud",
        ".password-store",
    ];
    const FORBIDDEN_HOME_PREFIXES: &[&[&str]] = &[
        &[".ssh"],
        &[".gnupg"],
        &[".aws"],
        &[".kube"],
        &[".docker"],
        &[".azure"],
        &[".gcloud"],
        &[".password-store"],
        &[".netrc"],
        &["_netrc"],
        &[".git-credentials"],
        &[".gitconfig"],
        &[".npmrc"],
        &[".pypirc"],
        &[".dockercfg"],
        &[".pgpass"],
        &[".my.cnf"],
        &[".bash_history"],
        &[".zsh_history"],
        &[".config", "gh"],
        &[".config", "gcloud"],
        &[".config", "berth"],
        &[".local", "state", "berth"],
        &[".local", "state", "ags"],
        &["library", "keychains"],
        &["library", "cookies"],
        &["library", "preferences"],
        &["library", "application support"],
        &["library", "mail"],
        &["library", "messages"],
        &["library", "safari"],
        &["library", "group containers"],
        &["library", "accounts"],
        &["appdata", "roaming"],
        &["appdata", "local", "packages"],
        &["appdata", "local", "microsoft", "credentials"],
    ];

    let comps: Vec<String> = rel_from_home
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return true;
    }

    for seg in &comps {
        if FORBIDDEN_ANY_SEGMENT.contains(&seg.as_str()) {
            return true;
        }
    }
    for prefix in FORBIDDEN_HOME_PREFIXES {
        if comps.len() >= prefix.len()
            && comps
                .iter()
                .zip(prefix.iter())
                .all(|(a, b)| a.as_str() == *b)
        {
            return true;
        }
    }
    if is_file {
        if let Some(last) = rel_from_home.file_name().and_then(|n| n.to_str())
            && is_forbidden_secret_filename(last, adapter_forbidden)
        {
            return true;
        }
        if is_forbidden_credential_leaf(rel_from_home) {
            return true;
        }
    }
    false
}

/// Rewrites literal host `<home>/<ai_dir>` and optional relocated `<ai_root>`
/// paths in UTF-8 text to `/home/dev/<ai_dir>`, including Windows backslash and
/// mixed-separator variants.
fn rewrite_host_agent_dir_paths_with_root(
    text: &str,
    ai_dir: &str,
    host_home: &Path,
    canon_home: Option<&Path>,
    explicit_ai_root: Option<&Path>,
    canon_ai_root: Option<&Path>,
) -> String {
    let ai_dir_clean = ai_dir.trim_matches(['/', '\\']);
    if ai_dir_clean.is_empty() {
        return text.to_string();
    }
    let guest_dir = format!("/home/dev/{ai_dir_clean}");
    let mut prefixes: Vec<String> = Vec::new();
    let mut push_unique = |s: String| {
        if !prefixes.contains(&s) {
            prefixes.push(s);
        }
    };
    for root in canon_ai_root.into_iter().chain(explicit_ai_root) {
        // R9 P2-07: Never rewrite bare relative provider roots (e.g. `.claude`)
        // which could match inside an already-rewritten `/home/dev/.claude/...`!
        if !root.is_absolute() {
            continue;
        }
        let raw = root.to_string_lossy();
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            continue;
        }
        push_unique(trimmed.replace('\\', "/"));
        if trimmed.contains('\\') {
            push_unique(trimmed.to_string());
        }
    }
    for home in canon_home.into_iter().chain(std::iter::once(host_home)) {
        let raw = home.to_string_lossy();
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            continue;
        }
        let fwd_home = trimmed.replace('\\', "/");
        push_unique(format!("{fwd_home}/{ai_dir_clean}"));
        push_unique(format!("{fwd_home}\\{ai_dir_clean}"));
        if trimmed.contains('\\') {
            push_unique(format!("{trimmed}\\{ai_dir_clean}"));
            push_unique(format!("{trimmed}/{ai_dir_clean}"));
        }
    }
    // Replace longer prefixes first so a shorter prefix cannot partially match a longer one.
    prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));

    let mut out = text.to_string();
    let mut replaced_any = false;
    for prefix in &prefixes {
        if prefix == &guest_dir {
            continue;
        }
        if !out.contains(prefix.as_str()) {
            continue;
        }
        // Require a component boundary after `<home>/<ai_dir>` so similarly named
        // sibling directories (e.g. `<home>/.claude-backup`) are never corrupted.
        let mut rebuilt = String::with_capacity(out.len());
        let bytes = out.as_bytes();
        let mut cursor = 0usize;
        while let Some(rel) = out[cursor..].find(prefix.as_str()) {
            let start = cursor + rel;
            let end = start + prefix.len();
            // R10-P2-08: Allow `file://` URI prefixes (`file:///home/alice/.claude/...`)
            // and explicit ASCII path delimiters while rejecting embedded matches after
            // `/` (outside `file://`), `\`, or ASCII/non-ASCII path characters!
            let before_slice = &out[..start];
            let before_boundary = start == 0
                || before_slice.ends_with("file://")
                || before_slice.chars().next_back().is_some_and(|c| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '"' | '\''
                                | '='
                                | ':'
                                | ','
                                | ';'
                                | '('
                                | '['
                                | '{'
                                | '<'
                                | '`'
                                | '|'
                                | '&'
                        )
                });
            let after_boundary = end == bytes.len() || is_path_end_boundary(bytes[end]);
            if before_boundary && after_boundary {
                rebuilt.push_str(&out[cursor..start]);
                rebuilt.push_str(&guest_dir);
                replaced_any = true;
                cursor = end;
            } else {
                rebuilt.push_str(&out[cursor..end]);
                cursor = end;
            }
        }
        rebuilt.push_str(&out[cursor..]);
        out = rebuilt;
    }
    // Normalize any trailing backslashes inside rewritten `/home/dev/<ai_dir>...`
    // tokens, including mixed forms such as `C:\Users\alice\.claude/hooks\guard.sh`.
    let guest_dir_bs = format!("{guest_dir}\\");
    let guest_dir_fs = format!("{guest_dir}/");
    if replaced_any && (out.contains(&guest_dir_bs) || out.contains(&guest_dir_fs)) {
        let mut normalized = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(idx) = rest.find(&guest_dir) {
            let after_prefix = idx + guest_dir.len();
            let next_byte = rest.as_bytes().get(after_prefix).copied();
            if !matches!(next_byte, Some(b'\\' | b'/')) {
                normalized.push_str(&rest[..after_prefix]);
                rest = &rest[after_prefix..];
                continue;
            }
            normalized.push_str(&rest[..after_prefix]);
            rest = &rest[after_prefix..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .unwrap_or(rest.len());
            normalized.push_str(&rest[..end].replace('\\', "/"));
            rest = &rest[end..];
        }
        normalized.push_str(rest);
        out = normalized;
    }
    out
}

/// Rewrites literal host `<home>/.claude` (and any relocated `CLAUDE_CONFIG_DIR` /
/// `CLAUDE_HOME`) paths in UTF-8 text to `/home/dev/.claude`, including Windows
/// backslash and mixed-separator variants.
pub fn rewrite_host_claude_paths(
    text: &str,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> String {
    let claude_root =
        crate::vm::host_session_store::resolve_native_provider_home("claude", host_home);
    let canon_claude_root = fs::canonicalize(&claude_root).ok();
    rewrite_host_agent_dir_paths_with_root(
        text,
        ".claude",
        host_home,
        canon_home,
        Some(&claude_root),
        canon_claude_root.as_deref(),
    )
}

fn is_path_start_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    if matches!(
        bytes[idx - 1],
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b'"'
            | b'\''
            | b'='
            | b':'
            | b'('
            | b'['
            | b'{'
            | b','
            | b';'
            | b'`'
            | b'<'
            | b'>'
    ) {
        return true;
    }
    idx >= 7 && bytes[idx - 7..idx].eq_ignore_ascii_case(b"file://")
}

fn is_path_end_boundary(byte: u8) -> bool {
    matches!(
        byte,
        b'/' | b'\\'
            | b' '
            | b'\t'
            | b'\n'
            | b'\r'
            | b'"'
            | b'\''
            | b','
            | b';'
            | b')'
            | b']'
            | b'}'
            | b':'
            | b'`'
            | b'<'
            | b'>'
            | b'\0'
    )
}

fn contains_path_token_prefix(text: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel_idx) = text[offset..].find(prefix) {
        let start = offset + rel_idx;
        let end = start + prefix.len();
        let before_ok = is_path_start_boundary(bytes, start);
        let after_ok = end == bytes.len() || is_path_end_boundary(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
        while offset < text.len() && !text.is_char_boundary(offset) {
            offset += 1;
        }
    }
    false
}

/// Reusable boundary guard detecting any unrewritten host `$HOME` / `canon_home`,
/// `/root/`, `/Users/`, `/mnt/[a-zA-Z]/`, Windows drive paths (`C:\`, `D:\`, `C:/`),
/// or host-only absolute POSIX paths outside safe guest prefixes (`/home/dev/`,
/// `/workspace`, `/opt/tools/`, `/run/sys-state/`, `/usr/`, `/bin/`, `/tmp/`,
/// `/etc/`, `/dev/`, `/proc/`).
pub fn contains_host_path_leak(text: &str, host_home: &Path, canon_home: Option<&Path>) -> bool {
    const SAFE_GUEST_PREFIXES: &[&str] = &[
        "/home/dev",
        "/workspace",
        "/opt/tools",
        "/run/sys-state",
        "/usr",
        "/bin",
        "/tmp",
        "/etc",
        "/dev",
        "/proc",
    ];

    // 1. Catch any unrewritten host `$HOME` / `canon_home` FIRST (even when
    //    `host_home` sits under `/tmp/...` in tests).
    for home in canon_home.into_iter().chain(std::iter::once(host_home)) {
        let raw = home.to_string_lossy();
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() || trimmed == "/" || trimmed == "/home/dev" {
            continue;
        }
        if contains_path_token_prefix(text, trimmed) {
            return true;
        }
        let fwd = trimmed.replace('\\', "/");
        if fwd != trimmed && contains_path_token_prefix(text, &fwd) {
            return true;
        }
    }

    let bytes = text.as_bytes();

    // 2. Catch Windows drive paths (`C:\`, `D:\`, `C:/`, JSON-escaped `C:\\`, etc.)
    //    without false-matching URL schemes like `http://` or `https://`.
    if bytes.len() >= 3 {
        for i in 0..=bytes.len() - 3 {
            if bytes[i].is_ascii_alphabetic()
                && bytes[i + 1] == b':'
                && matches!(bytes[i + 2], b'\\' | b'/')
                && (i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || matches!(bytes[i - 1], b'_' | b'-')))
            {
                return true;
            }
        }
    }

    // 3. Scan POSIX absolute path tokens.
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'/' {
            i += 1;
            continue;
        }
        // Skip URL `//` and require a valid path-start boundary + segment start char.
        if bytes.get(i + 1) == Some(&b'/')
            || !is_path_start_boundary(bytes, i)
            || !bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            i += 1;
            continue;
        }

        let mut end = i + 1;
        while end < bytes.len()
            && !matches!(
                bytes[end],
                b' ' | b'\t'
                    | b'\n'
                    | b'\r'
                    | b'"'
                    | b'\''
                    | b','
                    | b';'
                    | b')'
                    | b']'
                    | b'}'
                    | b':'
                    | b'`'
                    | b'<'
                    | b'>'
                    | b'\0'
            )
        {
            end += 1;
        }
        let candidate = &text[i..end];
        i = end;

        // Explicit host-only prefixes (caught even when single-segment).
        if candidate == "/root"
            || candidate.starts_with("/root/")
            || candidate == "/Users"
            || candidate.starts_with("/Users/")
        {
            return true;
        }
        if let Some(rest) = candidate.strip_prefix("/mnt/")
            && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && matches!(rest.as_bytes().get(1), None | Some(b'/'))
        {
            return true;
        }

        // Parent traversal out of any prefix is never safe.
        if candidate.split('/').any(|seg| seg == "..") {
            return true;
        }

        let is_safe_guest = SAFE_GUEST_PREFIXES.iter().any(|&prefix| {
            candidate == prefix
                || (candidate.starts_with(prefix)
                    && candidate.as_bytes().get(prefix.len()) == Some(&b'/'))
        });
        if is_safe_guest {
            continue;
        }

        // Flag any multi-segment absolute POSIX path outside safe guest prefixes.
        if candidate[1..]
            .split_once('/')
            .is_some_and(|(first, rest)| !first.is_empty() && !rest.is_empty())
        {
            return true;
        }
    }

    false
}

fn json_value_contains_host_path_leak(
    value: &Value,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> bool {
    match value {
        Value::String(s) => contains_host_path_leak(s, host_home, canon_home),
        Value::Array(items) => items
            .iter()
            .any(|item| json_value_contains_host_path_leak(item, host_home, canon_home)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            contains_host_path_leak(k, host_home, canon_home)
                || json_value_contains_host_path_leak(v, host_home, canon_home)
        }),
        _ => false,
    }
}

fn is_unavailable_guest_runtime(exe_token: &str) -> bool {
    let trimmed = exe_token.trim().trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "node"
            | "nodejs"
            | "npx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "tsx"
            | "ts-node"
            | "bun"
            | "bunx"
            | "deno"
            | "pwsh"
            | "powershell"
            | "powershell.exe"
            | "cmd"
            | "cmd.exe"
            | "ruby"
            | "irb"
            | "bundle"
            | "osascript"
    )
}

fn is_incompatible_hook_extension(path_or_token: &str) -> bool {
    let trimmed = path_or_token.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return false;
    }
    let file_name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "mjs" | "cjs" | "js" | "ts" | "tsx" | "jsx" | "ps1" | "bat" | "cmd" | "rb"
    )
}

fn parse_shebang_interpreter(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(b"#!") {
        return None;
    }
    let end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len())
        .min(256);
    let line = std::str::from_utf8(&bytes[2..end])
        .ok()?
        .trim_end_matches('\r')
        .trim();
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let first_base = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    if first_base == "env" {
        for tok in parts {
            if tok.starts_with('-') || tok.contains('=') {
                continue;
            }
            return Some(
                tok.rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(tok)
                    .to_ascii_lowercase(),
            );
        }
        return None;
    }
    Some(first_base)
}

fn is_guest_available_shebang_interpreter(interp: &str) -> bool {
    matches!(
        interp,
        "sh" | "bash" | "dash" | "python3" | "awk" | "mawk" | "sed" | "jq"
    )
}

fn is_guest_compatible_hook_file(rel_posix: &str, bytes: &[u8]) -> Result<(), &'static str> {
    if is_incompatible_hook_extension(rel_posix) {
        return Err("incompatible script extension");
    }
    if let Some(interp) = parse_shebang_interpreter(bytes)
        && !is_guest_available_shebang_interpreter(&interp)
    {
        return Err("unavailable shebang interpreter");
    }
    Ok(())
}

fn extract_claude_rel_posix_from_token(token: &str) -> Option<String> {
    let clean = token.trim().trim_matches(|c| c == '"' || c == '\'');
    let rel_raw = clean
        .strip_prefix("/home/dev/.claude/")
        .or_else(|| clean.strip_prefix("~/.claude/"))
        .or_else(|| clean.strip_prefix("$HOME/.claude/"))
        .or_else(|| clean.strip_prefix("${HOME}/.claude/"))?;
    let rel_path = normalize_safe_relpath(rel_raw).ok()?;
    Some(path_to_posix(&rel_path))
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((key, _)) = tok.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && key
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Splits a shell command line into individual unquoted sub-commands separated by
/// `;`, `&&`, `||`, `|`, or `\n` (even when operators are adjacent to tokens such
/// as `echo ready; node app.js`), then tokenizes each sub-command with `shlex`.
fn split_shell_subcommands(cmd: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut chars = cmd.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if !in_single && !in_double {
            match ch {
                ';' | '\n' => {
                    if !cur.trim().is_empty() {
                        segments.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                    continue;
                }
                '&' if chars.peek() == Some(&'&') => {
                    chars.next();
                    if !cur.trim().is_empty() {
                        segments.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                    continue;
                }
                '|' => {
                    if chars.peek() == Some(&'|') {
                        chars.next();
                    }
                    if !cur.trim().is_empty() {
                        segments.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        segments.push(cur);
    }

    segments
        .into_iter()
        .map(|seg| {
            shlex::split(&seg).unwrap_or_else(|| {
                seg.split_whitespace()
                    .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
                    .collect()
            })
        })
        .filter(|toks| !toks.is_empty())
        .collect()
}

fn inspect_host_claude_script_compatibility(
    claude_dir: &Path,
    canon_home: Option<&Path>,
    rel_posix: &str,
) -> bool {
    let Ok(rel_path) = normalize_safe_relpath(rel_posix) else {
        return false;
    };
    let host_script = claude_dir.join(&rel_path);
    let Ok(meta) = fs::symlink_metadata(&host_script) else {
        // Standalone settings unit tests may reference synthetic hook paths without creating
        // the script file on disk; extension + runtime checks still apply.
        return true;
    };
    let bytes = if meta.file_type().is_symlink() {
        let Ok(canon_file) = resolve_safe_symlink_target(
            canon_home,
            &host_script,
            rel_posix,
            DEFAULT_FORBIDDEN_SECRET_NAMES,
        ) else {
            return false;
        };
        match read_canonical_file_nofollow(&canon_file, MAX_SETTINGS_JSON_BYTES) {
            Ok((b, _)) => b,
            Err(_) => return false,
        }
    } else if meta.is_file() {
        match read_file_nofollow(claude_dir, &rel_path, MAX_SETTINGS_JSON_BYTES) {
            Ok((b, _)) => b,
            Err(_) => return false,
        }
    } else {
        return false;
    };
    is_guest_compatible_hook_file(rel_posix, &bytes).is_ok()
}

/// Skips leading env assignments and benign command wrappers (`exec`, `command`,
/// `nohup`, `env`, `nice`, `timeout`) and returns the index of the effective
/// executable inside `sub`.
fn effective_command_exe_index(sub: &[String]) -> Option<usize> {
    let mut idx = 0usize;
    while idx < sub.len() {
        let tok = sub[idx].as_str();
        if is_env_assignment_token(tok) {
            idx += 1;
            continue;
        }
        let base = tok
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(tok)
            .to_ascii_lowercase();
        match base.as_str() {
            "exec" | "command" | "nohup" => {
                idx += 1;
            }
            "env" => {
                idx += 1;
                while idx < sub.len() {
                    let flag = sub[idx].as_str();
                    if flag == "--" {
                        idx += 1;
                        break;
                    }
                    if flag == "-u" || flag == "--unset" {
                        idx = (idx + 2).min(sub.len());
                        continue;
                    }
                    if flag.starts_with('-') || is_env_assignment_token(flag) {
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "nice" => {
                idx += 1;
                if idx < sub.len() && sub[idx] == "-n" {
                    idx = (idx + 2).min(sub.len());
                }
            }
            "timeout" => {
                idx += 1;
                while idx < sub.len() && sub[idx].starts_with('-') {
                    let f = sub[idx].as_str();
                    if matches!(f, "-k" | "-s" | "--kill-after" | "--signal") {
                        idx = (idx + 2).min(sub.len());
                    } else {
                        idx += 1;
                    }
                }
                if idx < sub.len() {
                    idx += 1;
                }
            }
            _ => break,
        }
    }
    (idx < sub.len()).then_some(idx)
}

/// Extracts the first positional script operand for an interpreter (`python3`,
/// `sh`, `bash`, `dash`), returning `None` when `-c`/`-m` inline code/module
/// execution is used instead of a script file.
fn extract_interpreter_script_operand<'a>(exe_base: &str, args: &'a [String]) -> Option<&'a str> {
    let mut j = 0usize;
    match exe_base {
        "python3" | "python" => {
            while j < args.len() {
                let arg = args[j].as_str();
                if arg == "--" {
                    return args.get(j + 1).map(String::as_str);
                }
                if arg == "-c" || arg == "-m" || arg.starts_with("-c") || arg.starts_with("-m") {
                    return None;
                }
                if matches!(arg, "-W" | "-X" | "--check-hash-based-pycs") {
                    j += 2;
                    continue;
                }
                if arg.starts_with('-') && arg != "-" {
                    j += 1;
                    continue;
                }
                return Some(arg);
            }
            None
        }
        "sh" | "bash" | "dash" => {
            while j < args.len() {
                let arg = args[j].as_str();
                if arg == "--" {
                    return args.get(j + 1).map(String::as_str);
                }
                if matches!(arg, "-o" | "+o") {
                    j += 2;
                    continue;
                }
                if arg.starts_with('-') && arg[1..].contains('c') {
                    return None;
                }
                if (arg.starts_with('-') || arg.starts_with('+')) && arg.len() > 1 {
                    j += 1;
                    continue;
                }
                return Some(arg);
            }
            None
        }
        "." | "source" => {
            if args.first().map(String::as_str) == Some("--") {
                args.get(1).map(String::as_str)
            } else {
                args.first().map(String::as_str)
            }
        }
        _ => None,
    }
}

/// Distinguishes direct script execution from explicit interpreter execution.
enum SingleCommandTarget {
    Direct(String),
    Interpreter { interpreter: String, script: String },
}

/// Returns `true` only when `exe` invokes a guest system interpreter directly by
/// bare name (resolved on guest PATH) or under `/usr/bin/` or `/bin/` — NEVER an
/// unprojected path under `/home/dev/.claude/...` (such as a host virtualenv).
fn is_guest_system_interpreter_exe(exe: &str, exe_base: &str) -> bool {
    let clean = exe.trim().trim_matches(|c| c == '"' || c == '\'');
    clean.eq_ignore_ascii_case(exe_base)
        || clean
            .strip_prefix("/usr/bin/")
            .is_some_and(|b| b.eq_ignore_ascii_case(exe_base))
        || clean
            .strip_prefix("/bin/")
            .is_some_and(|b| b.eq_ignore_ascii_case(exe_base))
}

fn is_interpreter_script_pair_compatible(interpreter: &str, script_path: &str) -> bool {
    let ext = script_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(script_path)
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    !matches!(
        (interpreter, ext.as_deref()),
        ("sh" | "bash" | "dash" | "." | "source", Some("py"))
            | ("python3", Some("sh" | "bash" | "dash" | "zsh"))
    )
}

/// Extracts the execution target for a single non-chained command.
///
/// For guest system interpreter invocations (`python3`/`sh`/`bash`/`dash`), returns
/// [`SingleCommandTarget::Interpreter`]; for direct script invocations or custom
/// interpreter paths, returns [`SingleCommandTarget::Direct`]. Returns `None` for
/// chained shell pipelines or inline `-c`/`-m` commands.
fn extract_single_command_target(cmd: &str) -> Option<SingleCommandTarget> {
    let subs = split_shell_subcommands(cmd);
    if subs.len() != 1 {
        return None;
    }
    let tokens = &subs[0];
    let idx = effective_command_exe_index(tokens)?;
    let exe = &tokens[idx];
    let exe_base = exe
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(exe)
        .to_ascii_lowercase();
    if matches!(exe_base.as_str(), "python3" | "sh" | "bash" | "dash") {
        if !is_guest_system_interpreter_exe(exe, &exe_base) {
            return None;
        }
        let script = extract_interpreter_script_operand(&exe_base, &tokens[idx + 1..])?;
        Some(SingleCommandTarget::Interpreter {
            interpreter: exe_base,
            script: script.to_string(),
        })
    } else {
        Some(SingleCommandTarget::Direct(exe.clone()))
    }
}

fn validate_claude_script_operand(
    operand: &str,
    claude_dir: Option<&Path>,
    canon_home: Option<&Path>,
    projected_relpaths: Option<&BTreeSet<String>>,
) -> bool {
    if is_incompatible_hook_extension(operand) {
        return false;
    }
    if let Some(rel_posix) = extract_claude_rel_posix_from_token(operand) {
        if is_incompatible_hook_extension(&rel_posix) {
            return false;
        }
        // Require retained membership for EVERY `.claude/<rel>` script operand
        // (hooks, skills scripts, custom scripts) whenever the projected set is known.
        if let Some(projected) = projected_relpaths
            && !projected.contains(&rel_posix)
        {
            return false;
        }
        if let Some(cdir) = claude_dir
            && !inspect_host_claude_script_compatibility(cdir, canon_home, &rel_posix)
        {
            return false;
        }
    }
    true
}

fn is_guest_compatible_command(
    cmd: &str,
    claude_dir: Option<&Path>,
    canon_home: Option<&Path>,
    projected_relpaths: Option<&BTreeSet<String>>,
    depth: u8,
) -> bool {
    if cmd.trim().is_empty() || depth > 3 {
        return false;
    }
    let subcommands = split_shell_subcommands(cmd);
    if subcommands.is_empty() {
        return false;
    }

    for sub in &subcommands {
        let Some(idx) = effective_command_exe_index(sub) else {
            continue;
        };
        let exe = &sub[idx];
        if is_unavailable_guest_runtime(exe)
            || !validate_claude_script_operand(exe, claude_dir, canon_home, projected_relpaths)
        {
            return false;
        }

        let exe_base = exe
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(exe)
            .to_ascii_lowercase();
        let args = &sub[idx + 1..];

        // Shell `-c` inline scripts: recurse on the script string.
        if matches!(exe_base.as_str(), "sh" | "bash" | "dash") {
            let mut j = 0usize;
            while j < args.len() {
                let arg = args[j].as_str();
                if arg == "--" {
                    break;
                }
                if matches!(arg, "-o" | "+o") {
                    j += 2;
                    continue;
                }
                if arg.starts_with('-') && arg[1..].contains('c') {
                    if let Some(script_arg) = args.get(j + 1)
                        && !is_guest_compatible_command(
                            script_arg,
                            claude_dir,
                            canon_home,
                            projected_relpaths,
                            depth + 1,
                        )
                    {
                        return false;
                    }
                    break;
                }
                if !arg.starts_with('-') && !arg.starts_with('+') {
                    break;
                }
                j += 1;
            }
        }

        // Validate interpreter script operands (NEVER ordinary data-file operands
        // passed to tools like `rg TODO /workspace/src/main.ts` or `git diff app.js`).
        if let Some(script_operand) = extract_interpreter_script_operand(&exe_base, args)
            && (!is_interpreter_script_pair_compatible(&exe_base, script_operand)
                || !validate_claude_script_operand(
                    script_operand,
                    claude_dir,
                    canon_home,
                    projected_relpaths,
                ))
        {
            return false;
        }
    }

    true
}

fn is_safe_repo_relative_manifest_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with(['/', '\\', '~'])
        && !trimmed.contains('\\')
        && !trimmed.contains('\0')
        && !trimmed.split('/').any(|seg| seg.is_empty() || seg == "..")
}

fn is_local_marketplace_entry(entry: &Value, host_home: &Path, canon_home: Option<&Path>) -> bool {
    if json_value_contains_host_path_leak(entry, host_home, canon_home) {
        return true;
    }
    let Some(obj) = entry.as_object() else {
        return false;
    };
    let source_kind = obj
        .get("source")
        .and_then(|s| {
            s.as_str()
                .or_else(|| s.get("source").and_then(Value::as_str))
                .or_else(|| s.get("type").and_then(Value::as_str))
        })
        .map(|k| k.trim().to_ascii_lowercase());
    if matches!(
        source_kind.as_deref(),
        Some("directory" | "dir" | "file" | "local" | "path")
    ) {
        return true;
    }
    let is_known_remote = matches!(
        source_kind.as_deref(),
        Some("github" | "git" | "url" | "npm")
    );
    for path_opt in [
        obj.get("path").and_then(Value::as_str),
        obj.get("source")
            .and_then(Value::as_object)
            .and_then(|s| s.get("path"))
            .and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        if !is_known_remote || !is_safe_repo_relative_manifest_path(path_opt) {
            return true;
        }
    }
    false
}

fn is_valid_guest_hook_entry(
    hook_val: &Value,
    host_home: &Path,
    canon_home: Option<&Path>,
    claude_dir: &Path,
    projected_relpaths: Option<&BTreeSet<String>>,
) -> bool {
    if let Ok(encoded) = serde_json::to_vec(hook_val)
        && scan_for_secret_pattern(&encoded).is_some()
    {
        return false;
    }
    if json_value_contains_host_path_leak(hook_val, host_home, canon_home) {
        return false;
    }
    let Some(obj) = hook_val.as_object() else {
        return false;
    };
    let hook_type = obj.get("type").and_then(Value::as_str);
    if let Some(ty) = hook_type
        && !ty.eq_ignore_ascii_case("command")
    {
        return true;
    }
    if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
        return is_guest_compatible_command(
            cmd,
            Some(claude_dir),
            canon_home,
            projected_relpaths,
            0,
        );
    }
    hook_type.is_none()
}

fn sanitize_claude_hooks_value(
    hooks_val: &Value,
    host_home: &Path,
    canon_home: Option<&Path>,
    claude_dir: &Path,
    projected_relpaths: Option<&BTreeSet<String>>,
) -> Option<Value> {
    let hooks_obj = hooks_val.as_object()?;
    let mut clean_events = Map::new();

    for (event_name, event_val) in hooks_obj {
        let Some(entries) = event_val.as_array() else {
            continue;
        };
        let mut clean_entries = Vec::new();
        for entry in entries {
            let Some(entry_obj) = entry.as_object() else {
                continue;
            };
            if let Some(inner_hooks) = entry_obj.get("hooks").and_then(Value::as_array) {
                let kept_inner: Vec<Value> = inner_hooks
                    .iter()
                    .filter(|h| {
                        is_valid_guest_hook_entry(
                            h,
                            host_home,
                            canon_home,
                            claude_dir,
                            projected_relpaths,
                        )
                    })
                    .cloned()
                    .collect();
                if kept_inner.is_empty() {
                    continue;
                }
                let mut rebuilt = entry_obj.clone();
                rebuilt.insert("hooks".to_string(), Value::Array(kept_inner));
                let rebuilt_val = Value::Object(rebuilt);
                if !json_value_contains_host_path_leak(&rebuilt_val, host_home, canon_home)
                    && serde_json::to_vec(&rebuilt_val)
                        .ok()
                        .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none())
                {
                    clean_entries.push(rebuilt_val);
                }
            } else if entry_obj.contains_key("command") || entry_obj.contains_key("type") {
                if is_valid_guest_hook_entry(
                    entry,
                    host_home,
                    canon_home,
                    claude_dir,
                    projected_relpaths,
                ) {
                    clean_entries.push(entry.clone());
                }
            } else if !json_value_contains_host_path_leak(entry, host_home, canon_home)
                && serde_json::to_vec(entry)
                    .ok()
                    .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none())
            {
                clean_entries.push(entry.clone());
            }
        }
        if !clean_entries.is_empty() {
            clean_events.insert(event_name.clone(), Value::Array(clean_entries));
        }
    }

    (!clean_events.is_empty()).then_some(Value::Object(clean_events))
}

fn sanitize_claude_permissions_value(
    perms_val: &Value,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> Option<Value> {
    let perms_obj = perms_val.as_object()?;
    let mut clean = Map::new();
    for (k, v) in perms_obj {
        if contains_host_path_leak(k, host_home, canon_home) {
            continue;
        }
        match v {
            Value::Array(items) => {
                let kept: Vec<Value> = items
                    .iter()
                    .filter(|item| {
                        !json_value_contains_host_path_leak(item, host_home, canon_home)
                            && serde_json::to_vec(item)
                                .ok()
                                .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none())
                    })
                    .cloned()
                    .collect();
                if !kept.is_empty() {
                    clean.insert(k.clone(), Value::Array(kept));
                }
            }
            other => {
                if !json_value_contains_host_path_leak(other, host_home, canon_home)
                    && serde_json::to_vec(other)
                        .ok()
                        .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none())
                {
                    clean.insert(k.clone(), other.clone());
                }
            }
        }
    }
    (!clean.is_empty()).then_some(Value::Object(clean))
}

fn statusline_command_targets_available_guest_script(
    command: &str,
    projected_relpaths: Option<&BTreeSet<String>>,
) -> bool {
    let Some(target) = extract_single_command_target(command) else {
        return false;
    };
    match target {
        SingleCommandTarget::Interpreter {
            interpreter,
            script,
        } => {
            let clean = script.trim().trim_matches(|c| c == '"' || c == '\'');
            // Layer 2 installs `/opt/tools/statusline/claude.py` as 0644 Python;
            // ONLY `python3` may invoke it (reject `bash`/`sh`/`dash`).
            if clean == BUILTIN_CLAUDE_STATUSLINE_PATH {
                return interpreter == "python3";
            }
            if let Some(rel_posix) = extract_claude_rel_posix_from_token(clean)
                && is_interpreter_script_pair_compatible(&interpreter, &rel_posix)
                && let Some(projected) = projected_relpaths
                && projected.contains(&rel_posix)
            {
                return true;
            }
            false
        }
        SingleCommandTarget::Direct(exe) => {
            let clean = exe.trim().trim_matches(|c| c == '"' || c == '\'');
            if let Some(rel_posix) = extract_claude_rel_posix_from_token(clean)
                && let Some(projected) = projected_relpaths
                && projected.contains(&rel_posix)
            {
                return true;
            }
            false
        }
    }
}

fn is_secret_like_settings_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if is_forbidden_berth_env_key(&upper) {
        return true;
    }
    // Well-known non-secret Claude Code numeric token-budget settings whose
    // names contain "TOKENS" (values are still scanned by `scan_for_secret_pattern`).
    if matches!(
        upper.as_str(),
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS" | "MAX_THINKING_TOKENS"
    ) {
        return false;
    }
    if matches!(
        upper.as_str(),
        "ANTHROPIC_BASE_URL"
            | "ANTHROPIC_AUTH_TOKEN"
            | "ANTHROPIC_API_KEY"
            | "CLAUDE_CODE_OAUTH_TOKEN"
            | "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "FTP_PROXY"
            | "_BERTH_HOST_CALL_DEPTH"
    ) {
        return true;
    }
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASS",
        "AUTH",
        "COOKIE",
        "CREDENTIAL",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn rewrite_json_strings_claude_paths(
    value: &mut Value,
    host_home: &Path,
    canon_home: Option<&Path>,
) {
    match value {
        Value::String(s) => {
            let rewritten = rewrite_host_claude_paths(s, host_home, canon_home);
            if rewritten != *s {
                *s = rewritten;
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_json_strings_claude_paths(item, host_home, canon_home);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                rewrite_json_strings_claude_paths(v, host_home, canon_home);
            }
        }
        _ => {}
    }
}

/// Reads host `~/.claude/settings.json` (if present), sanitizes it through the
/// boundary compiler to preserve only guest-safe UI/workflow settings while
/// stripping host paths, host-local marketplaces & dependent plugins, incompatible
/// hooks, unprojected `statusLine` overrides, host `model` pins (unless
/// `BERTH_PRESERVE_HOST_MODEL=1`), and secret-like `env` entries, and returns
/// `.claude/workstation-settings.json` (plus any host statusline script directly
/// under `~/.claude/` projected safely).
pub fn build_sanitized_claude_settings_assets(
    host_home: &Path,
    include_hooks: bool,
) -> Result<Vec<SyncedAssetFile>, VmError> {
    build_sanitized_claude_settings_assets_with_options(
        host_home,
        include_hooks,
        preserve_host_model_from_env(),
        None,
    )
}

/// Same as [`build_sanitized_claude_settings_assets`] with explicit model
/// preservation and already-projected relative path controls.
pub fn build_sanitized_claude_settings_assets_with_options(
    host_home: &Path,
    include_hooks: bool,
    preserve_host_model: bool,
    projected_relpaths: Option<&BTreeSet<String>>,
) -> Result<Vec<SyncedAssetFile>, VmError> {
    build_sanitized_claude_settings_assets_internal(
        host_home,
        include_hooks,
        preserve_host_model,
        projected_relpaths,
        true,
    )
}

/// Recompiles sanitized Claude settings against a final post-trim retained asset
/// set (disabling projection of any extra statusline script not already retained).
pub fn recompile_sanitized_claude_settings_for_retained_assets(
    host_home: &Path,
    include_hooks: bool,
    preserve_host_model: bool,
    retained_relpaths: &BTreeSet<String>,
) -> Result<Option<SyncedAssetFile>, VmError> {
    let assets = build_sanitized_claude_settings_assets_internal(
        host_home,
        include_hooks,
        preserve_host_model,
        Some(retained_relpaths),
        false,
    )?;
    Ok(assets
        .into_iter()
        .find(|a| a.rel_path == GUEST_WORKSTATION_SETTINGS_RELPATH))
}

fn build_sanitized_claude_settings_assets_internal(
    host_home: &Path,
    include_hooks: bool,
    preserve_host_model: bool,
    projected_relpaths: Option<&BTreeSet<String>>,
    allow_extra_statusline_projection: bool,
) -> Result<Vec<SyncedAssetFile>, VmError> {
    const BUILTIN_CLAUDE_STATUSLINE_CMD: &str = "python3 -B /opt/tools/statusline/claude.py";
    const SAFE_SIMPLE_TOP_LEVEL_KEYS: &[&str] = &[
        "theme",
        "alwaysThinkingEnabled",
        "includeCoAuthoredBy",
        "cleanupPeriodDays",
        "preferredNotifChannel",
        "skipDangerousModePermissionPrompt",
    ];

    let canon_home = fs::canonicalize(host_home).ok();
    let claude_dir =
        crate::vm::host_session_store::resolve_native_provider_home("claude", host_home);
    let settings_path = claude_dir.join("settings.json");

    let src_map = match fs::symlink_metadata(&settings_path) {
        Ok(meta) => {
            let raw_opt = if meta.file_type().is_symlink() {
                resolve_safe_symlink_target(
                    canon_home.as_deref(),
                    &settings_path,
                    "settings.json",
                    DEFAULT_FORBIDDEN_SECRET_NAMES,
                )
                .ok()
                .and_then(|canon_file| {
                    read_canonical_file_nofollow(&canon_file, MAX_SETTINGS_JSON_BYTES).ok()
                })
                .map(|(b, _)| b)
            } else if meta.is_file() {
                read_file_nofollow(
                    &claude_dir,
                    Path::new("settings.json"),
                    MAX_SETTINGS_JSON_BYTES,
                )
                .ok()
                .map(|(b, _)| b)
            } else {
                None
            };
            raw_opt
                .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
                .and_then(|v| match v {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Map::new(),
        Err(e) => return Err(e.into()),
    };

    let mut sanitized = Map::new();

    // 1. Simple scalar preferences (secret-free & host-path-free).
    for &key in SAFE_SIMPLE_TOP_LEVEL_KEYS {
        let Some(mut val) = src_map.get(key).cloned() else {
            continue;
        };
        rewrite_json_strings_claude_paths(&mut val, host_home, canon_home.as_deref());
        if !json_value_contains_host_path_leak(&val, host_home, canon_home.as_deref())
            && serde_json::to_vec(&val)
                .ok()
                .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none())
        {
            sanitized.insert(key.to_string(), val);
        }
    }

    // 1b. Compatible structured maps (`modelSettings`, `pluginConfigs`): recursively
    //     validate every nested key and value so nested credential fields (e.g.
    //     `apiKey`, `token`, `secret`), secret patterns, or host-path leaks can
    //     NEVER enter the guest settings overlay while safe user preferences survive.
    for map_key in ["modelSettings", "pluginConfigs"] {
        if let Some(Value::Object(entries)) = src_map.get(map_key) {
            let mut clean_entries = Map::new();
            for (k, v) in entries {
                if is_secret_like_settings_env_key(k)
                    || contains_host_path_leak(k, host_home, canon_home.as_deref())
                {
                    continue;
                }
                let mut val_clone = v.clone();
                rewrite_json_strings_claude_paths(&mut val_clone, host_home, canon_home.as_deref());
                if json_value_contains_secret_or_host_leak(
                    &val_clone,
                    host_home,
                    canon_home.as_deref(),
                ) {
                    continue;
                }
                clean_entries.insert(k.clone(), val_clone);
            }
            if !clean_entries.is_empty() {
                sanitized.insert(map_key.to_string(), Value::Object(clean_entries));
            }
        }
    }

    // 2. Host `model` is omitted by default so fresh Berth sessions use the pool
    //    account's supported default model unless explicitly preserved.
    if preserve_host_model && let Some(mut model_val) = src_map.get("model").cloned() {
        rewrite_json_strings_claude_paths(&mut model_val, host_home, canon_home.as_deref());
        if !json_value_contains_host_path_leak(&model_val, host_home, canon_home.as_deref())
            && serde_json::to_vec(&model_val)
                .ok()
                .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none())
        {
            sanitized.insert("model".to_string(), model_val);
        }
    }

    // 3. Permissions: filter individual array rules so one host-path rule does not
    //    drop unrelated safe rules, while blocking all host-path leaks & secrets.
    if let Some(mut perms_val) = src_map.get("permissions").cloned() {
        rewrite_json_strings_claude_paths(&mut perms_val, host_home, canon_home.as_deref());
        if let Some(clean_perms) =
            sanitize_claude_permissions_value(&perms_val, host_home, canon_home.as_deref())
        {
            sanitized.insert("permissions".to_string(), clean_perms);
        }
    }

    // 4. `extraKnownMarketplaces`: strip host-local directory/file marketplaces and
    //    record their names so dependent `enabledPlugins` entries are stripped too.
    let mut stripped_marketplaces = BTreeSet::new();
    if let Some(Value::Object(mp_map)) = src_map.get("extraKnownMarketplaces") {
        let mut clean_mps = Map::new();
        for (mp_name, mp_val) in mp_map {
            let mut val_clone = mp_val.clone();
            rewrite_json_strings_claude_paths(&mut val_clone, host_home, canon_home.as_deref());
            let secret_hit = serde_json::to_vec(&val_clone)
                .ok()
                .is_none_or(|enc| scan_for_secret_pattern(&enc).is_some());
            if contains_host_path_leak(mp_name, host_home, canon_home.as_deref())
                || secret_hit
                || is_local_marketplace_entry(&val_clone, host_home, canon_home.as_deref())
            {
                stripped_marketplaces.insert(mp_name.clone());
                continue;
            }
            clean_mps.insert(mp_name.clone(), val_clone);
        }
        if !clean_mps.is_empty() {
            sanitized.insert(
                "extraKnownMarketplaces".to_string(),
                Value::Object(clean_mps),
            );
        }
    }

    // 5. `enabledPlugins`: strip any `<plugin>@<marketplace>` whose marketplace was
    //    stripped (or any entry leaking a host path or secret).
    if let Some(Value::Object(plugins_map)) = src_map.get("enabledPlugins") {
        let mut clean_plugins = Map::new();
        for (plugin_key, plugin_val) in plugins_map {
            if let Some((_, mp_name)) = plugin_key.rsplit_once('@')
                && stripped_marketplaces.contains(mp_name)
            {
                continue;
            }
            let mut val_clone = plugin_val.clone();
            rewrite_json_strings_claude_paths(&mut val_clone, host_home, canon_home.as_deref());
            if contains_host_path_leak(plugin_key, host_home, canon_home.as_deref())
                || json_value_contains_host_path_leak(&val_clone, host_home, canon_home.as_deref())
            {
                continue;
            }
            if serde_json::to_vec(&val_clone)
                .ok()
                .is_none_or(|enc| scan_for_secret_pattern(&enc).is_some())
            {
                continue;
            }
            clean_plugins.insert(plugin_key.clone(), val_clone);
        }
        if !clean_plugins.is_empty() {
            sanitized.insert("enabledPlugins".to_string(), Value::Object(clean_plugins));
        }
    }

    // 6. `hooks`: filter per hook command (dropping host-path leaks and guest-unavailable
    //    runtimes), prune empty matcher groups/events, and omit `hooks` if none survive.
    if include_hooks && let Some(mut hooks_val) = src_map.get("hooks").cloned() {
        rewrite_json_strings_claude_paths(&mut hooks_val, host_home, canon_home.as_deref());
        if let Some(clean_hooks) = sanitize_claude_hooks_value(
            &hooks_val,
            host_home,
            canon_home.as_deref(),
            &claude_dir,
            projected_relpaths,
        ) {
            sanitized.insert("hooks".to_string(), clean_hooks);
        }
    }

    // 7. `statusLine`: retain host statusLine ONLY when it passes leak + runtime checks
    //    AND its script is available in the guest; otherwise EXPLICITLY write the
    //    built-in VM statusline command into `workstation-settings.json` (which Claude
    //    loads via `--settings` with higher precedence than persistent `home.vhdx`) so
    //    stale/broken `statusLine` values in persistent `home.vhdx` can NEVER disable
    //    statusline rendering!
    let mut extra_statusline_asset: Option<SyncedAssetFile> = None;
    let mut has_valid_statusline = false;
    if let Some(mut sl_val) = src_map.get("statusLine").cloned() {
        rewrite_json_strings_claude_paths(&mut sl_val, host_home, canon_home.as_deref());
        let valid_type = match &sl_val {
            Value::String(_) => true,
            Value::Object(obj) => match obj.get("type") {
                None => true,
                Some(Value::String(t)) => t == "command",
                Some(_) => false,
            },
            _ => false,
        };
        let sl_secret_clean = serde_json::to_vec(&sl_val)
            .ok()
            .is_some_and(|enc| scan_for_secret_pattern(&enc).is_none());
        if valid_type
            && sl_secret_clean
            && !json_value_contains_host_path_leak(&sl_val, host_home, canon_home.as_deref())
            && let Some(cmd_str) = sl_val
                .get("command")
                .or(Some(&sl_val))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            if allow_extra_statusline_projection
                && is_guest_compatible_command(
                    cmd_str,
                    Some(&claude_dir),
                    canon_home.as_deref(),
                    None,
                    0,
                )
                && let Some(script_asset) = try_project_statusline_script(
                    host_home,
                    canon_home.as_deref(),
                    &claude_dir,
                    cmd_str,
                )
            {
                sanitized.insert("statusLine".to_string(), sl_val);
                extra_statusline_asset = Some(script_asset);
                has_valid_statusline = true;
            } else if statusline_command_targets_available_guest_script(cmd_str, projected_relpaths)
                && is_guest_compatible_command(
                    cmd_str,
                    Some(&claude_dir),
                    canon_home.as_deref(),
                    projected_relpaths,
                    0,
                )
            {
                sanitized.insert("statusLine".to_string(), sl_val);
                has_valid_statusline = true;
            }
        }
    }
    if !has_valid_statusline {
        sanitized.insert(
            "statusLine".to_string(),
            serde_json::json!({
                "type": "command",
                "command": BUILTIN_CLAUDE_STATUSLINE_CMD,
            }),
        );
    }

    // 8. `env`: strip secret-like keys, embedded secrets, and host-path leaks.
    if let Some(Value::Object(env_map)) = src_map.get("env") {
        let mut clean_env = Map::new();
        for (k, v) in env_map {
            if is_secret_like_settings_env_key(k) {
                continue;
            }
            let mut val_clone = v.clone();
            rewrite_json_strings_claude_paths(&mut val_clone, host_home, canon_home.as_deref());
            if json_value_contains_host_path_leak(&val_clone, host_home, canon_home.as_deref()) {
                continue;
            }
            let Ok(encoded) = serde_json::to_vec(&val_clone) else {
                continue;
            };
            if scan_for_secret_pattern(&encoded).is_some() {
                continue;
            }
            clean_env.insert(k.clone(), val_clone);
        }
        if !clean_env.is_empty() {
            sanitized.insert("env".to_string(), Value::Object(clean_env));
        }
    }

    if sanitized.is_empty() {
        return Ok(Vec::new());
    }

    let mut settings_bytes = serde_json::to_vec(&Value::Object(sanitized.clone()))
        .map_err(|e| VmError::AssetRejected(format!("serialize sanitized settings.json: {e}")))?;
    // P2 #4: If optional structured maps push the overlay past the 64 KiB cap,
    // shed them first (and ultimately retain at least the built-in statusLine)
    // so an oversized `pluginConfigs` can NEVER suppress StatusLine injection!
    if settings_bytes.len() > MAX_SANITIZED_SETTINGS_OUTPUT_BYTES {
        sanitized.remove("pluginConfigs");
        sanitized.remove("modelSettings");
        settings_bytes = serde_json::to_vec(&Value::Object(sanitized.clone())).map_err(|e| {
            VmError::AssetRejected(format!("serialize trimmed sanitized settings.json: {e}"))
        })?;
    }
    if settings_bytes.len() > MAX_SANITIZED_SETTINGS_OUTPUT_BYTES {
        let minimal = serde_json::json!({
            "statusLine": {
                "type": "command",
                "command": BUILTIN_CLAUDE_STATUSLINE_CMD,
            }
        });
        settings_bytes = serde_json::to_vec(&minimal)
            .map_err(|e| VmError::AssetRejected(format!("serialize minimal settings.json: {e}")))?;
        extra_statusline_asset = None;
    }
    let settings_str = std::str::from_utf8(&settings_bytes)
        .map_err(|e| VmError::AssetRejected(format!("non-UTF-8 sanitized settings.json: {e}")))?;
    if settings_bytes.len() > MAX_SANITIZED_SETTINGS_OUTPUT_BYTES
        || scan_for_secret_pattern(&settings_bytes).is_some()
        || contains_host_path_leak(settings_str, host_home, canon_home.as_deref())
    {
        return Ok(Vec::new());
    }

    let mut assets = vec![SyncedAssetFile {
        rel_path: GUEST_WORKSTATION_SETTINGS_RELPATH.to_string(),
        sha256_hex: sha256_bytes_hex(&settings_bytes),
        mode: Some(0o444),
        data_b64: BASE64.encode(&settings_bytes),
    }];
    if let Some(script_asset) = extra_statusline_asset {
        assets.push(script_asset);
    }

    Ok(assets)
}

fn try_project_statusline_script(
    host_home: &Path,
    canon_home: Option<&Path>,
    claude_dir: &Path,
    command: &str,
) -> Option<SyncedAssetFile> {
    let (interpreter_opt, script_operand) = match extract_single_command_target(command)? {
        SingleCommandTarget::Direct(exe) => (None, exe),
        SingleCommandTarget::Interpreter {
            interpreter,
            script,
        } => (Some(interpreter), script),
    };
    let rel_posix = extract_claude_rel_posix_from_token(&script_operand)?;
    if let Some(ref interp) = interpreter_opt
        && !is_interpreter_script_pair_compatible(interp, &rel_posix)
    {
        return None;
    }
    let rel_path = normalize_safe_relpath(&rel_posix).ok()?;
    if !is_valid_guest_workflow_rel_posix(&rel_posix)
        || is_forbidden_guestd_credential_relpath(&rel_path)
        || is_incompatible_hook_extension(&rel_posix)
    {
        return None;
    }
    let lower = rel_posix.to_ascii_lowercase();
    // Skip paths already handled by WorkflowAssetProjector, forbidden brand names, or secrets.
    if lower.starts_with("hooks/")
        || lower.starts_with("skills/")
        || lower.starts_with("agents/")
        || lower == "settings.json"
        || lower == "claude.md"
        || lower.contains("berth")
    {
        return None;
    }
    if is_forbidden_sensitive_home_relpath(
        &Path::new(".claude").join(&rel_path),
        DEFAULT_FORBIDDEN_SECRET_NAMES,
        true,
    ) {
        return None;
    }
    let host_script = claude_dir.join(&rel_path);
    let meta = fs::symlink_metadata(&host_script).ok()?;
    let (mut bytes, _) = if meta.file_type().is_symlink() {
        let canon_file = resolve_safe_symlink_target(
            canon_home,
            &host_script,
            &rel_posix,
            DEFAULT_FORBIDDEN_SECRET_NAMES,
        )
        .ok()?;
        read_canonical_file_nofollow(&canon_file, MAX_SETTINGS_JSON_BYTES).ok()?
    } else if meta.is_file() {
        read_file_nofollow(claude_dir, &rel_path, MAX_SETTINGS_JSON_BYTES).ok()?
    } else {
        return None;
    };
    if scan_for_secret_pattern(&bytes).is_some()
        || is_guest_compatible_hook_file(&rel_posix, &bytes).is_err()
    {
        return None;
    }
    if let Ok(text) = std::str::from_utf8(&bytes) {
        let rewritten = rewrite_host_claude_paths(text, host_home, canon_home);
        if contains_host_path_leak(&rewritten, host_home, canon_home) {
            return None;
        }
        if rewritten != text {
            bytes = rewritten.into_bytes();
        }
    }
    Some(SyncedAssetFile {
        rel_path: format!(".claude/{rel_posix}"),
        sha256_hex: sha256_bytes_hex(&bytes),
        mode: Some(0o555),
        data_b64: BASE64.encode(&bytes),
    })
}

/// Supported Codex `model_reasoning_effort` enum variants.
fn is_supported_codex_reasoning_effort(s: &str) -> bool {
    matches!(
        s.trim(),
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh"
    )
}

/// Supported Codex `personality` enum variants (verified against Codex serde schema).
fn is_supported_codex_personality(s: &str) -> bool {
    matches!(s.trim(), "none" | "friendly" | "pragmatic")
}

/// Supported Codex `service_tier` enum variants.
fn is_supported_codex_service_tier(s: &str) -> bool {
    matches!(s.trim(), "fast" | "flex")
}

/// Explicit schema-verified boolean keys under Codex `[notice]`.
fn is_supported_codex_notice_bool_key(key: &str) -> bool {
    matches!(
        key,
        "hide_full_access_warning"
            | "hide_world_writable_warning"
            | "hide_rate_limit_model_nudge"
            | "hide_gpt5_1_migration_prompt"
            | "hide_gpt-5.1-codex-max_migration_prompt"
    )
}

/// Explicit schema-verified boolean keys under Codex `[tui]` (`status_line` is a
/// list and `status_line_provider` is VM-owned, so neither may come from host).
fn is_supported_codex_tui_bool_key(key: &str) -> bool {
    matches!(
        key,
        "screen_reader_detection_done" | "animations" | "show_tooltips"
    )
}

fn is_allowed_codex_feature_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower != "tui_extensions_statusline"
        && !lower.contains("hook")
        && !lower.contains("plugin")
        && !lower.contains("marketplace")
}

fn is_valid_codex_loopback_gateway_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| trimmed.strip_prefix("http://localhost:"))
    else {
        return false;
    };
    let Some(port_str) = rest.strip_suffix("/v1") else {
        return false;
    };
    !port_str.is_empty() && port_str.parse::<u16>().is_ok()
}

fn validate_codex_adapter_base_table(base_table: &toml::Table) -> Result<(), VmError> {
    let provider_ok = base_table
        .get("model_provider")
        .and_then(toml::Value::as_str)
        == Some("local");
    let analytics_disabled = base_table
        .get("analytics")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("enabled"))
        .and_then(toml::Value::as_bool)
        == Some(false);
    let local_provider = base_table
        .get("model_providers")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("local"))
        .and_then(toml::Value::as_table);
    let local_provider_ok = local_provider.is_some_and(|lp| {
        lp.get("base_url")
            .and_then(toml::Value::as_str)
            .is_some_and(is_valid_codex_loopback_gateway_url)
            && lp.get("env_key").and_then(toml::Value::as_str) == Some("OPENAI_API_KEY")
            && lp.get("wire_api").and_then(toml::Value::as_str) == Some("responses")
            && lp.get("supports_websockets").and_then(toml::Value::as_bool) == Some(false)
    });
    let shell_policy = base_table
        .get("shell_environment_policy")
        .and_then(toml::Value::as_table);
    let shell_policy_ok = shell_policy.is_some_and(|sp| {
        let inherit_ok = sp.get("inherit").and_then(toml::Value::as_str) == Some("core");
        let excludes_ok = sp
            .get("exclude")
            .and_then(toml::Value::as_array)
            .is_some_and(|arr| {
                let mut excludes = BTreeSet::new();
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return false;
                    };
                    excludes.insert(s);
                }
                excludes.contains("OPENAI_API_KEY") && excludes.contains("OPENAI_BASE_URL")
            });
        inherit_ok && excludes_ok
    });
    if !(provider_ok && analytics_disabled && local_provider_ok && shell_policy_ok) {
        return Err(VmError::InvalidConfig(
            "adapter base .codex/config.toml violates mandatory gateway or shell-isolation contract"
                .to_string(),
        ));
    }
    Ok(())
}

fn build_codex_bridged_mcp_entry(name: &str, timeout_opt: Option<f64>) -> toml::Table {
    let timeout = timeout_opt
        .filter(|t| t.is_finite() && *t > 0.0)
        .map(|t| t.clamp(10.0, 120.0))
        .unwrap_or(DEFAULT_BRIDGED_MCP_STARTUP_TIMEOUT_SEC);
    let mut srv_tbl = toml::Table::new();
    srv_tbl.insert(
        "command".to_string(),
        toml::Value::String("ssh".to_string()),
    );
    srv_tbl.insert(
        "args".to_string(),
        toml::Value::Array(vec![
            toml::Value::String("-T".to_string()),
            toml::Value::String("-o".to_string()),
            toml::Value::String("BatchMode=yes".to_string()),
            toml::Value::String("workstation".to_string()),
            toml::Value::String("--".to_string()),
            toml::Value::String(crate::workstation::MCP_BRIDGE_EXEC_PREFIX.to_string()),
            toml::Value::String(name.to_string()),
        ]),
    );
    srv_tbl.insert(
        "startup_timeout_sec".to_string(),
        toml::Value::Float(timeout),
    );
    srv_tbl
}

fn build_codex_mandatory_overlay(
    mut table: toml::Table,
    base_table: &toml::Table,
    host_tui_bools: &BTreeMap<String, bool>,
    host_feature_bools: &BTreeMap<String, bool>,
) -> toml::Table {
    // 1. Always trust `/workspace` so Codex never blocks on an interactive trust prompt.
    let mut ws_tbl = toml::Table::new();
    ws_tbl.insert(
        "trust_level".to_string(),
        toml::Value::String("trusted".to_string()),
    );
    let mut projects_tbl = toml::Table::new();
    projects_tbl.insert("/workspace".to_string(), toml::Value::Table(ws_tbl));
    table.insert("projects".to_string(), toml::Value::Table(projects_tbl));

    // 2. `[features]`: safe host booleans + mandatory `tui_extensions_statusline = true`.
    let mut features_tbl = toml::Table::new();
    for (k, &v) in host_feature_bools {
        features_tbl.insert(k.clone(), toml::Value::Boolean(v));
    }
    features_tbl.insert(
        "tui_extensions_statusline".to_string(),
        toml::Value::Boolean(true),
    );
    table.insert("features".to_string(), toml::Value::Table(features_tbl));

    // 3. `[tui]`: safe host booleans + mandatory VM statusline provider.
    let mut tui_tbl = toml::Table::new();
    for (k, &v) in host_tui_bools {
        tui_tbl.insert(k.clone(), toml::Value::Boolean(v));
    }
    let mut provider_tbl = toml::Table::new();
    provider_tbl.insert(
        "server".to_string(),
        toml::Value::String("usage-statusline".to_string()),
    );
    provider_tbl.insert(
        "tool".to_string(),
        toml::Value::String("statusline".to_string()),
    );
    tui_tbl.insert(
        "status_line_provider".to_string(),
        toml::Value::Table(provider_tbl),
    );
    table.insert("tui".to_string(), toml::Value::Table(tui_tbl));

    // 4. `[mcp_servers]`: mandatory guest `/opt/tools/statusline/codex.py` reserved first;
    //    bridged host MCP servers are added deterministically within remaining byte budget.
    let mut mcp_tbl = toml::Table::new();
    let mut sl_tbl = toml::Table::new();
    sl_tbl.insert(
        "command".to_string(),
        toml::Value::String("python3".to_string()),
    );
    sl_tbl.insert(
        "args".to_string(),
        toml::Value::Array(vec![
            toml::Value::String("-B".to_string()),
            toml::Value::String("-u".to_string()),
            toml::Value::String("/opt/tools/statusline/codex.py".to_string()),
        ]),
    );
    mcp_tbl.insert("usage-statusline".to_string(), toml::Value::Table(sl_tbl));
    table.insert("mcp_servers".to_string(), toml::Value::Table(mcp_tbl));

    // 5. Re-assert mandatory gateway & security core from `base_table`.
    for &mandatory_key in &[
        "model_provider",
        "analytics",
        "model_providers",
        "shell_environment_policy",
    ] {
        if let Some(val) = base_table.get(mandatory_key) {
            table.insert(mandatory_key.to_string(), val.clone());
        }
    }

    table
}

fn validate_codex_rendered_toml(
    rendered: &str,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> bool {
    rendered.len() <= MAX_SANITIZED_SETTINGS_OUTPUT_BYTES
        && toml::from_str::<toml::Table>(rendered).is_ok()
        && scan_for_secret_pattern(rendered.as_bytes()).is_none()
        && !contains_host_path_leak(rendered, host_home, canon_home)
}

/// Packs neutral SSH-bridged MCP server entries deterministically onto `table`
/// while strictly preserving `<= MAX_SANITIZED_SETTINGS_OUTPUT_BYTES` (64 KiB)
/// so mandatory gateway config, `/workspace` trust, and built-in statusline can
/// NEVER be displaced by oversized MCP lists.
fn append_bounded_codex_bridged_mcps(
    table: &mut toml::Table,
    bridged_mcp_servers: &BTreeMap<String, Option<f64>>,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> Option<String> {
    let mut added_names: Vec<String> = Vec::new();
    let base_len = toml::to_string(table).ok()?.len();
    if base_len > MAX_SANITIZED_SETTINGS_OUTPUT_BYTES {
        return None;
    }

    let mut approx_len = base_len;
    if let Some(mcp_tbl) = table
        .get_mut("mcp_servers")
        .and_then(toml::Value::as_table_mut)
    {
        for (name, &timeout_opt) in bridged_mcp_servers {
            if !crate::workstation::is_valid_mcp_server_name(name)
                || name.eq_ignore_ascii_case("usage-statusline")
            {
                continue;
            }
            let est_entry = name.len() * 2 + 192;
            if approx_len + est_entry > MAX_SANITIZED_SETTINGS_OUTPUT_BYTES {
                break;
            }
            mcp_tbl.insert(
                name.clone(),
                toml::Value::Table(build_codex_bridged_mcp_entry(name, timeout_opt)),
            );
            added_names.push(name.clone());
            approx_len += est_entry;
        }
    }

    // Exact serialized size + leak + secret verification, popping excess bridged
    // servers from the end if exact TOML formatting exceeds the 64 KiB budget.
    loop {
        if let Ok(rendered) = toml::to_string(table)
            && validate_codex_rendered_toml(&rendered, host_home, canon_home)
        {
            return Some(rendered);
        }
        let last = added_names.pop()?;
        if let Some(mcp_tbl) = table
            .get_mut("mcp_servers")
            .and_then(toml::Value::as_table_mut)
        {
            mcp_tbl.remove(&last);
        }
    }
}

fn read_host_codex_config_table(
    host_home: &Path,
    canon_home: Option<&Path>,
) -> Option<toml::Table> {
    let codex_dir = host_home.join(".codex");
    let config_path = codex_dir.join("config.toml");
    let meta = fs::symlink_metadata(&config_path).ok()?;
    let (raw_bytes, _) = if meta.file_type().is_symlink() {
        let canon_file = resolve_safe_symlink_target(
            canon_home,
            &config_path,
            "config.toml",
            DEFAULT_FORBIDDEN_SECRET_NAMES,
        )
        .ok()?;
        read_canonical_file_nofollow(&canon_file, MAX_SETTINGS_JSON_BYTES).ok()?
    } else if meta.is_file() {
        read_file_nofollow(
            &codex_dir,
            Path::new("config.toml"),
            MAX_SETTINGS_JSON_BYTES,
        )
        .ok()?
    } else {
        return None;
    };
    let text = std::str::from_utf8(&raw_bytes).ok()?;
    toml::from_str::<toml::Table>(text).ok()
}

/// Composes the final guest `.codex/config.toml` by merging schema-validated,
/// secret-free, host-path-free preferences from host `~/.codex/config.toml`,
/// mandatory VM `/workspace` trust, VM built-in `/opt/tools/statusline/codex.py`,
/// and bounded neutral SSH-bridged host MCP server entries onto `base_toml`.
///
/// Guarantees:
/// - Fails closed with [`VmError::InvalidConfig`] if `base_toml` is malformed,
///   missing mandatory gateway/security keys, or even the minimal core exceeds
///   `MAX_SANITIZED_SETTINGS_OUTPUT_BYTES` (64 KiB) or fails leak/secret checks.
/// - Host config can NEVER override `model_provider`, `analytics`,
///   `model_providers`, `shell_environment_policy`, `[projects."/workspace"]`,
///   `[mcp_servers.usage-statusline]`, `[tui].status_line_provider`, or
///   `[features].tui_extensions_statusline`.
/// - Mandatory gateway + workspace trust + built-in statusline are reserved
///   FIRST; optional host preferences and bridged MCP servers are packed
///   deterministically strictly within 64 KiB so oversized host configs or MCP
///   lists can NEVER cause tier-0 `.codex/config.toml` to overflow the 256 KiB frame cap.
pub fn build_sanitized_codex_config_toml(
    base_toml: &str,
    host_home: &Path,
    bridged_mcp_servers: &BTreeMap<String, Option<f64>>,
) -> Result<String, VmError> {
    let base_table = toml::from_str::<toml::Table>(base_toml).map_err(|e| {
        VmError::InvalidConfig(format!("invalid adapter base .codex/config.toml: {e}"))
    })?;
    validate_codex_adapter_base_table(&base_table)?;

    let canon_home = fs::canonicalize(host_home).ok();
    let empty_bools = BTreeMap::new();

    let mut merged = base_table.clone();
    let mut host_tui_bools = BTreeMap::new();
    let mut host_feature_bools = BTreeMap::new();

    if let Some(host) = read_host_codex_config_table(host_home, canon_home.as_deref()) {
        // Allowlisted schema-validated non-path top-level preferences only (explicitly
        // omits `model`, `model_instructions_file`, `projects`, `marketplaces`,
        // `plugins`, `hooks`, `sandbox_workspace_write`, raw `mcp_servers`, and all
        // gateway keys).
        if let Some(s) = host
            .get("model_reasoning_effort")
            .and_then(toml::Value::as_str)
            && is_supported_codex_reasoning_effort(s)
        {
            merged.insert(
                "model_reasoning_effort".to_string(),
                toml::Value::String(s.trim().to_string()),
            );
        }
        if let Some(s) = host.get("personality").and_then(toml::Value::as_str)
            && is_supported_codex_personality(s)
        {
            merged.insert(
                "personality".to_string(),
                toml::Value::String(s.trim().to_string()),
            );
        }
        if let Some(s) = host.get("service_tier").and_then(toml::Value::as_str)
            && is_supported_codex_service_tier(s)
        {
            merged.insert(
                "service_tier".to_string(),
                toml::Value::String(s.trim().to_string()),
            );
        }

        // `[notice]`: explicit schema-verified boolean keys only.
        if let Some(notice_tbl) = host.get("notice").and_then(toml::Value::as_table) {
            let mut clean_notice = toml::Table::new();
            for (k, v) in notice_tbl {
                if is_supported_codex_notice_bool_key(k)
                    && let Some(b) = v.as_bool()
                {
                    clean_notice.insert(k.clone(), toml::Value::Boolean(b));
                }
            }
            if !clean_notice.is_empty() {
                merged.insert("notice".to_string(), toml::Value::Table(clean_notice));
            }
        }

        // `[tui]`: explicit schema-verified boolean keys only (`status_line_provider` is VM-owned).
        if let Some(tui_tbl) = host.get("tui").and_then(toml::Value::as_table) {
            for (k, v) in tui_tbl {
                if is_supported_codex_tui_bool_key(k)
                    && let Some(b) = v.as_bool()
                {
                    host_tui_bools.insert(k.clone(), b);
                }
            }
        }

        // `[features]`: safe boolean keys excluding host-dependent hook/plugin/marketplace
        // flags (`tui_extensions_statusline = true` is VM-owned).
        if let Some(feat_tbl) = host.get("features").and_then(toml::Value::as_table) {
            for (k, v) in feat_tbl {
                if is_allowed_codex_feature_key(k)
                    && let Some(b) = v.as_bool()
                {
                    host_feature_bools.insert(k.clone(), b);
                }
            }
        }
    }

    // Attempt 1: mandatory core + validated host preferences + bounded bridged MCPs.
    let mut composed =
        build_codex_mandatory_overlay(merged, &base_table, &host_tui_bools, &host_feature_bools);
    if let Some(rendered) = append_bounded_codex_bridged_mcps(
        &mut composed,
        bridged_mcp_servers,
        host_home,
        canon_home.as_deref(),
    ) {
        return Ok(rendered);
    }

    // Attempt 2 (bounded fallback): drop optional host preferences, keep mandatory core +
    // deterministically bounded bridged MCPs strictly within 64 KiB.
    let mut fallback =
        build_codex_mandatory_overlay(base_table.clone(), &base_table, &empty_bools, &empty_bools);
    if let Some(rendered) = append_bounded_codex_bridged_mcps(
        &mut fallback,
        bridged_mcp_servers,
        host_home,
        canon_home.as_deref(),
    ) {
        return Ok(rendered);
    }

    // Final minimal core MUST still pass size, TOML parse, secret, and host-path validation.
    let minimal =
        build_codex_mandatory_overlay(base_table.clone(), &base_table, &empty_bools, &empty_bools);
    let rendered = toml::to_string(&minimal).map_err(|e| {
        VmError::InvalidConfig(format!("serialize minimal .codex/config.toml: {e}"))
    })?;
    if !validate_codex_rendered_toml(&rendered, host_home, canon_home.as_deref()) {
        return Err(VmError::InvalidConfig(
            "minimal mandatory .codex/config.toml failed 64 KiB, secret, or host-path validation"
                .to_string(),
        ));
    }
    Ok(rendered)
}

/// Checks whether `filename` matches either the adapter's forbidden list or
/// [`DEFAULT_FORBIDDEN_SECRET_NAMES`] (ASCII case-insensitive).
pub fn is_forbidden_secret_filename(filename: &str, adapter_forbidden: &[&str]) -> bool {
    let trimmed = filename.trim();
    DEFAULT_FORBIDDEN_SECRET_NAMES
        .iter()
        .chain(adapter_forbidden.iter())
        .any(|forbidden| trimmed.eq_ignore_ascii_case(forbidden))
}

/// Fast compiled secret scanner matching common API keys, PATs, and private keys.
///
/// Returns the matched secret category label (never returning the secret text itself).
fn is_non_secret_numeric_token_budget_key(key: &str, value: &Value) -> bool {
    value.is_number()
        && matches!(
            key.trim().to_ascii_uppercase().as_str(),
            "MAXTOKENS"
                | "MAX_TOKENS"
                | "MAXOUTPUTTOKENS"
                | "MAX_OUTPUT_TOKENS"
                | "CLAUDE_CODE_MAX_OUTPUT_TOKENS"
                | "MAXTHINKINGTOKENS"
                | "MAX_THINKING_TOKENS"
                | "THINKINGBUDGETTOKENS"
                | "THINKING_BUDGET_TOKENS"
                | "TOKENBUDGET"
                | "TOKEN_BUDGET"
                | "TOKENLIMIT"
                | "TOKEN_LIMIT"
        )
}

fn is_secret_like_structured_json_key(key: &str, value: &Value) -> bool {
    if is_non_secret_numeric_token_budget_key(key, value) {
        return false;
    }
    let upper = key.trim().to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS" | "MAX_THINKING_TOKENS"
    ) {
        // Non-numeric values under token-budget keys are rejected in structured maps!
        return true;
    }
    is_secret_like_settings_env_key(key)
}

fn json_value_contains_secret_or_host_leak(
    value: &Value,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
        Value::String(s) => {
            contains_host_path_leak(s, host_home, canon_home)
                || scan_for_secret_pattern(s.as_bytes()).is_some()
        }
        Value::Array(items) => items
            .iter()
            .any(|v| json_value_contains_secret_or_host_leak(v, host_home, canon_home)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            is_secret_like_structured_json_key(k, v)
                || contains_host_path_leak(k, host_home, canon_home)
                || scan_for_secret_pattern(k.as_bytes()).is_some()
                || json_value_contains_secret_or_host_leak(v, host_home, canon_home)
        }),
    }
}

pub fn scan_for_secret_pattern(bytes: &[u8]) -> Option<&'static str> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        // Scan lossy ASCII substrings for binary/mixed files too.
        let lossy = String::from_utf8_lossy(bytes);
        return scan_secret_str(&lossy);
    };
    scan_secret_str(text)
}

fn scan_secret_str(text: &str) -> Option<&'static str> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            (
                "anthropic_api_key",
                Regex::new(r"sk-ant-[A-Za-z0-9_-]{8,}").expect("valid regex"),
            ),
            (
                "openai_project_key",
                Regex::new(r"sk-proj-[A-Za-z0-9_-]{8,}").expect("valid regex"),
            ),
            (
                "github_pat",
                Regex::new(r"(?:ghp|gho)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}")
                    .expect("valid regex"),
            ),
            (
                "pem_private_key",
                Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid regex"),
            ),
            (
                "aws_access_key_id",
                Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid regex"),
            ),
            (
                "xai_api_key",
                Regex::new(r"\bxai-[A-Za-z0-9_-]{16,}\b").expect("valid regex"),
            ),
        ]
    });
    for (label, regex) in patterns {
        if regex.is_match(text) {
            return Some(*label);
        }
    }
    None
}

fn is_in_hooks_dir(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    lower == "hooks" || lower.starts_with("hooks/") || lower.contains("/hooks/")
}

fn is_hook_script_executable_in_vm(rel_posix: &str, bytes: &[u8]) -> bool {
    if !is_in_hooks_dir(rel_posix) {
        return false;
    }
    if bytes.starts_with(b"#!") {
        return true;
    }
    let lower = rel_posix.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("sh" | "bash" | "zsh" | "py")
    )
}

fn is_hook_or_script_path(rel_posix: &str, is_executable: bool) -> bool {
    if is_executable || is_in_hooks_dir(rel_posix) {
        return true;
    }
    let lower = rel_posix.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("sh" | "bash" | "zsh" | "ps1" | "bat" | "cmd")
    )
}

fn normalize_safe_relpath(raw: &str) -> Result<PathBuf, VmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(VmError::AssetRejected(format!(
            "invalid empty or NUL relative path '{raw}'"
        )));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VmError::AssetRejected(format!(
                    "disallowed path traversal or absolute path '{raw}'"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(VmError::AssetRejected(format!(
            "relative path '{raw}' resolved to empty path"
        )));
    }
    Ok(out)
}

fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns `true` iff `rel_posix` satisfies deployed `berth-guestd::validate_workflow_rel_path`
/// (non-empty, no literal backslash or NUL byte, no leading `/`, no empty/`.`/`..` segments).
fn is_valid_guest_workflow_rel_posix(rel_posix: &str) -> bool {
    !rel_posix.is_empty()
        && !rel_posix.contains('\\')
        && !rel_posix.contains('\0')
        && !rel_posix.starts_with('/')
        && !rel_posix
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

enum NoFollowReadError {
    Symlink,
    TooLarge(usize),
    Io(std::io::Error),
}

#[cfg(unix)]
fn read_opened_regular_file(
    mut file: fs::File,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), NoFollowReadError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = file.metadata().map_err(NoFollowReadError::Io)?;
    if !meta.is_file() {
        return Err(NoFollowReadError::Symlink);
    }
    if meta.len() > max_bytes as u64 {
        return Err(NoFollowReadError::TooLarge(max_bytes));
    }
    let is_exec = (meta.permissions().mode() & 0o111) != 0;

    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = (&mut file).take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(NoFollowReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(NoFollowReadError::TooLarge(max_bytes));
    }
    Ok((buf, is_exec))
}

#[cfg(unix)]
fn read_file_nofollow(
    ai_root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), NoFollowReadError> {
    use rustix::fs::{CWD, Mode, OFlags, openat};

    let mut dir_fd = openat(
        CWD,
        ai_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_rustix_open_err)?;

    let parts: Vec<&std::ffi::OsStr> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Err(NoFollowReadError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty relative path",
        )));
    }

    for dir_part in &parts[..parts.len() - 1] {
        dir_fd = openat(
            &dir_fd,
            *dir_part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_rustix_open_err)?;
    }

    let file_fd = openat(
        &dir_fd,
        parts[parts.len() - 1],
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_rustix_open_err)?;

    read_opened_regular_file(fs::File::from(file_fd), max_bytes)
}

#[cfg(unix)]
fn read_canonical_file_nofollow(
    canon_file: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), NoFollowReadError> {
    use rustix::fs::{CWD, Mode, OFlags, openat};

    let file_fd = openat(
        CWD,
        canon_file,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_rustix_open_err)?;
    read_opened_regular_file(fs::File::from(file_fd), max_bytes)
}

#[cfg(unix)]
fn map_rustix_open_err(err: rustix::io::Errno) -> NoFollowReadError {
    if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::NOTDIR {
        NoFollowReadError::Symlink
    } else {
        NoFollowReadError::Io(std::io::Error::from(err))
    }
}

#[cfg(not(unix))]
fn read_file_nofollow(
    ai_root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), NoFollowReadError> {
    read_canonical_file_nofollow(&ai_root.join(rel_path), max_bytes)
}

#[cfg(not(unix))]
fn read_canonical_file_nofollow(
    full: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), NoFollowReadError> {
    let meta = fs::symlink_metadata(full).map_err(NoFollowReadError::Io)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(NoFollowReadError::Symlink);
    }
    if meta.len() > max_bytes as u64 {
        return Err(NoFollowReadError::TooLarge(max_bytes));
    }
    let mut file = fs::File::open(full).map_err(NoFollowReadError::Io)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = (&mut file).take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(NoFollowReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(NoFollowReadError::TooLarge(max_bytes));
    }
    Ok((buf, false))
}
