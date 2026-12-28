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

/// Guest home Claude configuration directory used when rewriting host paths.
const GUEST_CLAUDE_DIR: &str = "/home/dev/.claude";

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

/// Environment variable allowing users to opt out of default host hook projection.
pub const DISABLE_HOST_HOOKS_ENV: &str = "BERTH_DISABLE_HOST_HOOKS";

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
        let ai_root = host_home.join(&ai_dir_rel);

        let root_meta = match fs::symlink_metadata(&ai_root) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let sync_message = ControlMessage::WorkflowAssetSync {
                    session_id: session_id.to_string(),
                    generation,
                    files: Vec::new(),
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
            };
            return Ok(AssetProjectionReport {
                sync_message,
                projected_files,
                diagnostics,
                missing_allowlisted,
            });
        }

        let canon_home = fs::canonicalize(host_home).ok();
        let mut candidates = Vec::new();
        let mut visited_dir_stack = BTreeSet::new();
        if let Ok(canon_ai) = fs::canonicalize(&ai_root) {
            visited_dir_stack.insert(canon_ai);
        }
        let mut total_visited_dirs = 0usize;
        let mut tier2_dirs_per_skill: BTreeMap<String, usize> = BTreeMap::new();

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
            match fs::symlink_metadata(&target) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing_allowlisted.push(rel_posix);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::InvalidPath,
                        rel_path: rel_posix,
                        message: format!("skipped unreadable workflow entry: {e}"),
                    });
                    continue;
                }
                Err(e) => return Err(e.into()),
            }

            // Walk intermediate components if raw_rel has multiple segments, validating
            // any symlink component against the inside-`$HOME` non-sensitive boundary.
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
                if let Ok(m) = fs::symlink_metadata(&cur)
                    && m.file_type().is_symlink()
                {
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
                            diagnostics.push(diag);
                            escaped_parent = true;
                            break;
                        }
                    }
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

            // Rewrite literal host `$HOME/.claude` paths inside projected UTF-8 hook
            // scripts so host hooks execute cleanly against `/home/dev/.claude` in-VM.
            if is_hook_candidate && let Ok(text) = std::str::from_utf8(&bytes) {
                let rewritten = rewrite_host_claude_paths(text, host_home, canon_home.as_deref());
                if rewritten != text {
                    bytes = rewritten.into_bytes();
                }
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
        let sync_message = ControlMessage::WorkflowAssetSync {
            session_id: session_id.to_string(),
            generation,
            files: projected_files.clone(),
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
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
                        diagnostics.push(diag);
                        return Ok(());
                    }
                };
                let target_meta = match fs::symlink_metadata(&canon_target) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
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
                return Ok(());
            }
            if let Some(skill_key) = nested_tier2_skill_key(&rel_posix) {
                let count = tier2_dirs_per_skill.entry(skill_key).or_insert(0);
                if *count >= MAX_TIER2_DIRS_PER_SKILL {
                    return Ok(());
                }
                *count += 1;
            }
            let Ok(canon_dir) = fs::canonicalize(&effective_host_path) else {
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
            let children: Vec<(PathBuf, PathBuf)> = match fs::read_dir(&effective_host_path) {
                Ok(rd) if is_tier2_skill_subdir => {
                    let mut bounded: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
                    for entry in rd.take(MAX_TIER2_DIR_SCAN).flatten() {
                        let fname = entry.file_name();
                        let item = (rel_path.join(&fname), effective_host_path.join(fname));
                        bounded.insert(item);
                        if bounded.len() > MAX_TIER2_CHILDREN_PER_DIR {
                            bounded.pop_last();
                        }
                    }
                    bounded
                        .into_iter()
                        .map(|(child_rel, child_host)| (child_host, child_rel))
                        .collect()
                }
                Ok(rd) => {
                    let mut all: Vec<(PathBuf, PathBuf)> = rd
                        .filter_map(|e| {
                            e.ok().map(|x| {
                                let fname = x.file_name();
                                (effective_host_path.join(&fname), rel_path.join(fname))
                            })
                        })
                        .collect();
                    all.sort_by(|a, b| a.1.cmp(&b.1));
                    all
                }
                Err(_) => {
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
    } else if stripped.starts_with("hooks/") || stripped.starts_with("agents/") {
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

/// Rewrites literal host `<home>/.claude` paths in UTF-8 text to `/home/dev/.claude`,
/// including Windows backslash and mixed-separator variants.
pub fn rewrite_host_claude_paths(
    text: &str,
    host_home: &Path,
    canon_home: Option<&Path>,
) -> String {
    let mut prefixes: Vec<String> = Vec::new();
    let mut push_unique = |s: String| {
        if !prefixes.contains(&s) {
            prefixes.push(s);
        }
    };
    for home in canon_home.into_iter().chain(std::iter::once(host_home)) {
        let raw = home.to_string_lossy();
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            continue;
        }
        let fwd_home = trimmed.replace('\\', "/");
        push_unique(format!("{fwd_home}/.claude"));
        push_unique(format!("{fwd_home}\\.claude"));
        if trimmed.contains('\\') {
            push_unique(format!("{trimmed}\\.claude"));
            push_unique(format!("{trimmed}/.claude"));
        }
    }
    // Replace longer prefixes first so a shorter prefix cannot partially match a longer one.
    prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));

    let mut out = text.to_string();
    let mut replaced_any = false;
    for prefix in &prefixes {
        if prefix == GUEST_CLAUDE_DIR {
            continue;
        }
        if out.contains(prefix.as_str()) {
            out = out.replace(prefix.as_str(), GUEST_CLAUDE_DIR);
            replaced_any = true;
        }
    }
    // Normalize any trailing backslashes inside rewritten `/home/dev/.claude...`
    // tokens, including mixed forms such as `C:\Users\alice\.claude/hooks\guard.sh`.
    if replaced_any && (out.contains("/home/dev/.claude\\") || out.contains("/home/dev/.claude/")) {
        let mut normalized = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(idx) = rest.find("/home/dev/.claude") {
            let after_prefix = idx + GUEST_CLAUDE_DIR.len();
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

/// Reads host `~/.claude/settings.json` (if present), sanitizes it to preserve
/// only safe UI/workflow settings while stripping secret-like `env` entries and
/// embedded secrets, rewrites literal host `$HOME/.claude` paths to
/// `/home/dev/.claude`, and returns `.claude/settings.json` (plus any host
/// statusline script directly under `~/.claude/` referenced by `statusLine.command`).
pub fn build_sanitized_claude_settings_assets(
    host_home: &Path,
    include_hooks: bool,
) -> Result<Vec<SyncedAssetFile>, VmError> {
    const SAFE_TOP_LEVEL_KEYS: &[&str] = &[
        "statusLine",
        "hooks",
        "permissions",
        "theme",
        "model",
        "alwaysThinkingEnabled",
        "includeCoAuthoredBy",
        "enabledPlugins",
        "extraKnownMarketplaces",
        "cleanupPeriodDays",
        "preferredNotifChannel",
    ];

    let canon_home = fs::canonicalize(host_home).ok();
    let claude_dir = host_home.join(".claude");
    let settings_path = claude_dir.join("settings.json");

    let meta = match fs::symlink_metadata(&settings_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };

    let (raw_bytes, _) = if meta.file_type().is_symlink() {
        let Ok(canon_file) = resolve_safe_symlink_target(
            canon_home.as_deref(),
            &settings_path,
            "settings.json",
            DEFAULT_FORBIDDEN_SECRET_NAMES,
        ) else {
            return Ok(Vec::new());
        };
        match read_canonical_file_nofollow(&canon_file, MAX_SETTINGS_JSON_BYTES) {
            Ok(data) => data,
            Err(_) => return Ok(Vec::new()),
        }
    } else if meta.is_file() {
        match read_file_nofollow(
            &claude_dir,
            Path::new("settings.json"),
            MAX_SETTINGS_JSON_BYTES,
        ) {
            Ok(data) => data,
            Err(_) => return Ok(Vec::new()),
        }
    } else {
        return Ok(Vec::new());
    };

    let Ok(Value::Object(src_map)) = serde_json::from_slice::<Value>(&raw_bytes) else {
        return Ok(Vec::new());
    };

    let mut sanitized = Map::new();
    for &key in SAFE_TOP_LEVEL_KEYS {
        if key == "hooks" && !include_hooks {
            continue;
        }
        let Some(mut val) = src_map.get(key).cloned() else {
            continue;
        };
        rewrite_json_strings_claude_paths(&mut val, host_home, canon_home.as_deref());
        // Fail closed on any preserved section that still embeds a secret pattern.
        if let Ok(encoded) = serde_json::to_vec(&val)
            && scan_for_secret_pattern(&encoded).is_none()
        {
            sanitized.insert(key.to_string(), val);
        }
    }

    if let Some(Value::Object(env_map)) = src_map.get("env") {
        let mut clean_env = Map::new();
        for (k, v) in env_map {
            if is_secret_like_settings_env_key(k) {
                continue;
            }
            let mut val_clone = v.clone();
            rewrite_json_strings_claude_paths(&mut val_clone, host_home, canon_home.as_deref());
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

    let settings_bytes = serde_json::to_vec(&Value::Object(sanitized.clone()))
        .map_err(|e| VmError::AssetRejected(format!("serialize sanitized settings.json: {e}")))?;
    if settings_bytes.len() > MAX_SANITIZED_SETTINGS_OUTPUT_BYTES
        || scan_for_secret_pattern(&settings_bytes).is_some()
    {
        return Ok(Vec::new());
    }

    let mut assets = vec![SyncedAssetFile {
        rel_path: GUEST_WORKSTATION_SETTINGS_RELPATH.to_string(),
        sha256_hex: sha256_bytes_hex(&settings_bytes),
        mode: Some(0o444),
        data_b64: BASE64.encode(&settings_bytes),
    }];

    // If `statusLine.command` references a script directly under `/home/dev/.claude/<rel>`
    // (outside `hooks/`/`skills/`/`agents/` which are already projected), project it too
    // after full symlink + secret + path-rewrite checks so host statuslines work in-VM.
    if let Some(cmd_str) = sanitized
        .get("statusLine")
        .and_then(|v| v.get("command").or(Some(v)))
        .and_then(|v| v.as_str())
        && let Some(script_asset) =
            try_project_statusline_script(host_home, canon_home.as_deref(), &claude_dir, cmd_str)
    {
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
    let tokens: Vec<String> = shlex::split(command).unwrap_or_else(|| {
        command
            .split_whitespace()
            .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
            .collect()
    });
    for token in tokens {
        let rel_raw = token
            .strip_prefix("/home/dev/.claude/")
            .or_else(|| token.strip_prefix("~/.claude/"))
            .or_else(|| token.strip_prefix("$HOME/.claude/"))
            .or_else(|| token.strip_prefix("${HOME}/.claude/"));
        let Some(rel_raw) = rel_raw else {
            continue;
        };
        let Ok(rel_path) = normalize_safe_relpath(rel_raw) else {
            continue;
        };
        let rel_posix = path_to_posix(&rel_path);
        if !is_valid_guest_workflow_rel_posix(&rel_posix)
            || is_forbidden_guestd_credential_relpath(&rel_path)
        {
            continue;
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
            continue;
        }
        if is_forbidden_sensitive_home_relpath(
            &Path::new(".claude").join(&rel_path),
            DEFAULT_FORBIDDEN_SECRET_NAMES,
            true,
        ) {
            continue;
        }
        let host_script = claude_dir.join(&rel_path);
        let Ok(meta) = fs::symlink_metadata(&host_script) else {
            continue;
        };
        let (mut bytes, _) = if meta.file_type().is_symlink() {
            let Ok(canon_file) = resolve_safe_symlink_target(
                canon_home,
                &host_script,
                &rel_posix,
                DEFAULT_FORBIDDEN_SECRET_NAMES,
            ) else {
                continue;
            };
            read_canonical_file_nofollow(&canon_file, MAX_SETTINGS_JSON_BYTES).ok()?
        } else if meta.is_file() {
            read_file_nofollow(claude_dir, &rel_path, MAX_SETTINGS_JSON_BYTES).ok()?
        } else {
            continue;
        };
        if scan_for_secret_pattern(&bytes).is_some() {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let rewritten = rewrite_host_claude_paths(text, host_home, canon_home);
            if rewritten != text {
                bytes = rewritten.into_bytes();
            }
        }
        return Some(SyncedAssetFile {
            rel_path: format!(".claude/{rel_posix}"),
            sha256_hex: sha256_bytes_hex(&bytes),
            mode: Some(0o555),
            data_b64: BASE64.encode(&bytes),
        });
    }
    None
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

fn is_hook_script_executable_in_vm(rel_posix: &str, bytes: &[u8]) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    let in_hooks_dir = lower == "hooks" || lower.starts_with("hooks/") || lower.contains("/hooks/");
    if !in_hooks_dir {
        return false;
    }
    if bytes.starts_with(b"#!") {
        return true;
    }
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("sh" | "bash" | "zsh" | "py")
    )
}

fn is_hook_or_script_path(rel_posix: &str, is_executable: bool) -> bool {
    if is_executable {
        return true;
    }
    let lower = rel_posix.to_ascii_lowercase();
    let in_hooks_dir = lower == "hooks" || lower.starts_with("hooks/") || lower.contains("/hooks/");
    if in_hooks_dir {
        return true;
    }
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
