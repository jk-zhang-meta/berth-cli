//! Capability-aware, read-only `WorkflowAssetProjector`.
//!
//! Reads ONLY an adapter's [`WorkflowAssetSpec`] (ZERO per-agent hardcoding!):
//! - Traverses allowlisted host paths using `O_NOFOLLOW` on Unix (plus symlink
//!   metadata guards on all platforms) to reject symlink escapes and TOCTOU races.
//! - Unconditionally blocks [`DEFAULT_FORBIDDEN_SECRET_NAMES`] and all
//!   adapter-declared `forbidden_secret_names`.
//! - Runs a fast compiled secret-pattern scanner (`sk-ant-`, `sk-proj-`, `ghp_`,
//!   `gho_`, `github_pat_`, `-----BEGIN .* PRIVATE KEY-----`, `AKIA...`, `xai-`)
//!   rejecting secret-bearing files with actionable diagnostics (never logging the
//!   secret value itself!).
//! - Flags hooks and executable scripts requiring explicit approval when
//!   `spec.hooks_require_explicit_approval` is enabled.
//! - Emits a deterministic, immutable [`ControlMessage::WorkflowAssetSync`] generation.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use regex::Regex;

use berth_protocol::{ControlMessage, SyncedAssetFile};

use crate::agent_adapter::{DEFAULT_FORBIDDEN_SECRET_NAMES, WorkflowAssetSpec};
use crate::vm::backend::{VmError, sha256_bytes_hex};

/// Default per-asset file size limit (1 MiB).
pub const DEFAULT_MAX_ASSET_FILE_BYTES: usize = 1024 * 1024;
/// Default aggregate workflow asset payload budget (4 MiB).
pub const DEFAULT_MAX_TOTAL_ASSET_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of projected workflow files per generation.
pub const DEFAULT_MAX_ASSET_FILES: usize = 256;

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

    /// Scans allowlisted host paths declared in `spec`, rejecting symlinks,
    /// forbidden secret filenames, embedded secrets, and unapproved hooks, and
    /// emits an immutable [`ControlMessage::WorkflowAssetSync`] payload.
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

        // Also audit top-level forbidden secret filenames if an adapter spec mistakenly includes them.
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
                Err(e) => return Err(e.into()),
            }

            // Walk component-by-component with O_NOFOLLOW to reject intermediate symlinks.
            if let Err(diag) = verify_no_symlink_components(&ai_root, &rel_path) {
                diagnostics.push(diag);
                continue;
            }

            self.collect_entry(
                &ai_root,
                &rel_path,
                spec,
                &mut projected_files,
                &mut diagnostics,
                &mut total_bytes,
            )?;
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

    fn collect_entry(
        &self,
        ai_root: &Path,
        rel_path: &Path,
        spec: &WorkflowAssetSpec,
        projected_files: &mut Vec<SyncedAssetFile>,
        diagnostics: &mut Vec<AssetDiagnostic>,
        total_bytes: &mut usize,
    ) -> Result<(), VmError> {
        let full_path = ai_root.join(rel_path);
        let rel_posix = path_to_posix(rel_path);

        let meta = fs::symlink_metadata(&full_path)?;
        if meta.file_type().is_symlink() {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::SymlinkEscape,
                rel_path: rel_posix,
                message: "refusing to follow symlink while projecting read-only workflow assets"
                    .to_string(),
            });
            return Ok(());
        }

        if let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) {
            if is_forbidden_secret_filename(name, spec.forbidden_secret_names) {
                diagnostics.push(AssetDiagnostic {
                    kind: AssetDiagnosticKind::ForbiddenSecretFile,
                    rel_path: rel_posix,
                    message: format!(
                        "blocked forbidden credential filename '{name}' from read-only workflow asset sync"
                    ),
                });
                return Ok(());
            }
            // Skip nested hidden metadata/trash/VCS directories and junk files (e.g.
            // `.claude/skills/.trash/*`, `.git`, `.DS_Store`, `node_modules`,
            // `__pycache__`) so deleted trash never pollutes `/home/dev` or
            // consumes the control frame budget. Checked AFTER secret diagnostics
            // so forbidden credential files are always audited and reported.
            if rel_path.components().count() > 1
                && (name.starts_with('.')
                    || matches!(name, "node_modules" | "__pycache__" | "target"))
            {
                return Ok(());
            }
        }

        if meta.is_dir() {
            let mut children: Vec<PathBuf> = fs::read_dir(&full_path)?
                .filter_map(|e| e.ok().map(|x| rel_path.join(x.file_name())))
                .collect();
            children.sort();
            for child in children {
                self.collect_entry(
                    ai_root,
                    &child,
                    spec,
                    projected_files,
                    diagnostics,
                    total_bytes,
                )?;
            }
            return Ok(());
        }

        if !meta.is_file() {
            return Ok(());
        }

        if projected_files.len() >= self.policy.max_files {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::SizeLimitExceeded,
                rel_path: rel_posix,
                message: format!(
                    "exceeded maximum workflow asset file count ({})",
                    self.policy.max_files
                ),
            });
            return Ok(());
        }

        let (bytes, is_executable) =
            match read_file_nofollow(ai_root, rel_path, self.policy.max_file_bytes) {
                Ok(data) => data,
                Err(NoFollowReadError::Symlink) => {
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::SymlinkEscape,
                        rel_path: rel_posix,
                        message: "O_NOFOLLOW rejected symlink during workflow asset read"
                            .to_string(),
                    });
                    return Ok(());
                }
                Err(NoFollowReadError::TooLarge(max)) => {
                    diagnostics.push(AssetDiagnostic {
                        kind: AssetDiagnosticKind::SizeLimitExceeded,
                        rel_path: rel_posix,
                        message: format!("workflow asset exceeds max_file_bytes ({max})"),
                    });
                    return Ok(());
                }
                Err(NoFollowReadError::Io(e)) => return Err(e.into()),
            };

        if let Some(secret_kind) = scan_for_secret_pattern(&bytes) {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::EmbeddedSecret,
                rel_path: rel_posix,
                message: format!(
                    "detected embedded secret pattern ({secret_kind}); remove secret material before syncing workflow assets"
                ),
            });
            return Ok(());
        }

        let is_hook_candidate = is_hook_or_script_path(&rel_posix, is_executable);
        if spec.hooks_require_explicit_approval
            && is_hook_candidate
            && !self.policy.allow_all_hooks
            && !self.policy.approved_hook_paths.contains(&rel_posix)
        {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::UnapprovedHook,
                rel_path: rel_posix.clone(),
                message: format!(
                    "hook or executable script '{rel_posix}' requires explicit user approval before projecting into the Micro-VM"
                ),
            });
            return Ok(());
        }

        if total_bytes.saturating_add(bytes.len()) > self.policy.max_total_bytes {
            diagnostics.push(AssetDiagnostic {
                kind: AssetDiagnosticKind::SizeLimitExceeded,
                rel_path: rel_posix,
                message: format!(
                    "aggregate workflow asset size exceeds max_total_bytes ({})",
                    self.policy.max_total_bytes
                ),
            });
            return Ok(());
        }

        *total_bytes += bytes.len();
        let mode = if is_executable { 0o555 } else { 0o444 };
        projected_files.push(SyncedAssetFile {
            rel_path: rel_posix,
            sha256_hex: sha256_bytes_hex(&bytes),
            mode: Some(mode),
            data_b64: BASE64.encode(&bytes),
        });
        Ok(())
    }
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

fn verify_no_symlink_components(base: &Path, rel: &Path) -> Result<(), AssetDiagnostic> {
    let mut cur = base.to_path_buf();
    let mut walked = PathBuf::new();
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            walked.push(part);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(AssetDiagnostic {
                    kind: AssetDiagnosticKind::SymlinkEscape,
                    rel_path: path_to_posix(&walked),
                    message: format!(
                        "symlink component '{}' rejected to prevent host path escape",
                        path_to_posix(&walked)
                    ),
                });
            }
        }
    }
    Ok(())
}

enum NoFollowReadError {
    Symlink,
    TooLarge(usize),
    Io(std::io::Error),
}

#[cfg(unix)]
fn read_file_nofollow(
    ai_root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), NoFollowReadError> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use std::os::unix::fs::PermissionsExt;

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

    let mut file = fs::File::from(file_fd);
    let meta = file.metadata().map_err(NoFollowReadError::Io)?;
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
    let full = ai_root.join(rel_path);
    let meta = fs::symlink_metadata(&full).map_err(NoFollowReadError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(NoFollowReadError::Symlink);
    }
    if meta.len() > max_bytes as u64 {
        return Err(NoFollowReadError::TooLarge(max_bytes));
    }
    let mut file = fs::File::open(&full).map_err(NoFollowReadError::Io)?;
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
