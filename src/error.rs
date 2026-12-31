//! Actionable typed errors for ags.
//!
//! Each error variant includes enough context for the user to understand
//! what went wrong and what to do next. Internal propagation uses `anyhow`;
//! the public API exposes these `thiserror` types.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// A candidate match returned when a session ID is ambiguous.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    /// Provider slug (e.g. `"claude-code"`).
    pub provider: String,
    /// Resolved path to the session file.
    pub path: PathBuf,
}

/// Formats [`AgsError::AmbiguousSessionId`] truthfully for both cross-provider
/// and intra-provider collisions (never repeating `codex, codex` or suggesting
/// `--source <alias>` when all matches already belong to one provider).
fn format_ambiguous_session_id(session_id: &str, candidates: &[Candidate]) -> String {
    let mut unique_providers: Vec<&str> = Vec::new();
    for c in candidates {
        if !unique_providers.contains(&c.provider.as_str()) {
            unique_providers.push(c.provider.as_str());
        }
    }
    if unique_providers.len() == 1 {
        let provider = unique_providers[0];
        const MAX_PREVIEW: usize = 3;
        let mut names: Vec<String> = candidates
            .iter()
            .take(MAX_PREVIEW)
            .map(|c| {
                c.path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| c.path.display().to_string())
            })
            .collect();
        names.sort();
        let preview = if candidates.len() > MAX_PREVIEW {
            format!(
                "{}, +{} more",
                names.join(", "),
                candidates.len() - MAX_PREVIEW
            )
        } else {
            names.join(", ")
        };
        format!(
            "Session '{session_id}' matched multiple {provider} sessions ({preview}). Pass a longer session ID or use --source <file-path> to disambiguate."
        )
    } else {
        format!(
            "Session '{session_id}' found in multiple providers: {}. Use --source <alias> to choose.",
            unique_providers.join(", ")
        )
    }
}

/// Errors that ags surfaces to the user.
///
/// Every variant carries enough context to render an actionable message
/// *and* to serialize as a stable JSON `error_type` string.
#[derive(Debug, thiserror::Error)]
pub enum AgsError {
    /// Session ID not found in any installed provider.
    #[error(
        "Session '{session_id}' not found. Checked: {providers_checked:?} ({sessions_scanned} sessions scanned). Run 'ags convert list' to see all sessions."
    )]
    SessionNotFound {
        session_id: String,
        providers_checked: Vec<String>,
        sessions_scanned: usize,
    },

    /// Session ID matched multiple sessions — user must disambiguate.
    #[error("{}", format_ambiguous_session_id(.session_id, .candidates))]
    AmbiguousSessionId {
        session_id: String,
        candidates: Vec<Candidate>,
    },

    /// Unknown provider alias in CLI input.
    #[error("Unknown provider alias '{alias}'. Known aliases: {}", known_aliases.join(", "))]
    UnknownProviderAlias {
        alias: String,
        known_aliases: Vec<String>,
    },

    /// Provider cannot perform the requested operation.
    ///
    /// Reasons distinguish: binary missing, no readable roots, no writable
    /// roots, permission denied. A missing binary is only a hard error for
    /// `resume` (the target must be launchable); reads/writes may still work
    /// if roots exist.
    #[error("{provider}: {reason}")]
    ProviderUnavailable {
        provider: String,
        reason: String,
        evidence: Vec<String>,
    },

    /// Failed to parse a session from its native format.
    #[error("Failed to read {provider} session at {}: {detail}", path.display())]
    SessionReadError {
        path: PathBuf,
        provider: String,
        detail: String,
    },

    /// Failed to write a converted session to disk.
    #[error("Failed to write {provider} session to {}: {detail}", path.display())]
    SessionWriteError {
        path: PathBuf,
        provider: String,
        detail: String,
    },

    /// Target session file already exists and `--force` was not supplied.
    #[error(
        "Session already exists at {}. Use --force to overwrite (creates .bak backup).",
        existing_path.display()
    )]
    SessionConflict {
        session_id: String,
        existing_path: PathBuf,
    },

    /// Canonical session failed validation checks.
    ///
    /// `errors` are fatal (pipeline stops); `warnings` and `info` are
    /// surfaced in UX/JSON output but don't block conversion.
    #[error("Session validation failed: {}", errors.join("; "))]
    ValidationError {
        errors: Vec<String>,
        warnings: Vec<String>,
        info: Vec<String>,
    },

    /// Read-back verification failed after writing — this is a ags bug.
    #[error(
        "Written file(s) could not be read back ({provider}). This is a bug in ags. Detail: {detail}"
    )]
    VerifyFailed {
        provider: String,
        written_paths: Vec<PathBuf>,
        detail: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_not_found_display() {
        let err = AgsError::SessionNotFound {
            session_id: "abc-123".to_string(),
            providers_checked: vec!["claude-code".to_string(), "codex".to_string()],
            sessions_scanned: 42,
        };
        let msg = err.to_string();
        assert!(msg.contains("abc-123"), "should contain session id");
        assert!(msg.contains("42 sessions scanned"), "should contain count");
        assert!(
            msg.contains("ags convert list"),
            "should suggest ags convert list"
        );
    }

    #[test]
    fn ambiguous_session_id_display() {
        let err = AgsError::AmbiguousSessionId {
            session_id: "shared-id".to_string(),
            candidates: vec![
                Candidate {
                    provider: "claude-code".to_string(),
                    path: PathBuf::from("/home/.claude/session.jsonl"),
                },
                Candidate {
                    provider: "codex".to_string(),
                    path: PathBuf::from("/home/.codex/session.jsonl"),
                },
            ],
        };
        let msg = err.to_string();
        assert!(msg.contains("shared-id"));
        assert!(msg.contains("claude-code"));
        assert!(msg.contains("codex"));
        assert!(msg.contains("--source"));
    }

    #[test]
    fn ambiguous_session_id_intra_provider_display() {
        let err = AgsError::AmbiguousSessionId {
            session_id: "aaaa".to_string(),
            candidates: vec![
                Candidate {
                    provider: "codex".to_string(),
                    path: PathBuf::from(
                        "/private/home/.codex/sessions/2026/12/30/rollout-2026-12-30T01-00-00-1111aaaa.jsonl",
                    ),
                },
                Candidate {
                    provider: "codex".to_string(),
                    path: PathBuf::from(
                        "/private/home/.codex/sessions/2026/12/30/rollout-2026-12-30T02-00-00-2222aaaa.jsonl",
                    ),
                },
            ],
        };
        let msg = err.to_string();
        assert!(msg.contains("aaaa"), "msg: {msg}");
        assert!(msg.contains("multiple codex sessions"), "msg: {msg}");
        assert!(
            !msg.contains("codex, codex"),
            "must not duplicate provider: {msg}"
        );
        assert!(
            !msg.contains("Use --source <alias>"),
            "must not suggest --source <alias> for same-provider collision: {msg}"
        );
        assert!(msg.contains("--source <file-path>"), "msg: {msg}");
        assert!(msg.contains("1111aaaa.jsonl"), "msg: {msg}");
        assert!(msg.contains("2222aaaa.jsonl"), "msg: {msg}");
        assert!(
            !msg.contains("/private/home"),
            "should avoid dumping private directory prefix: {msg}"
        );
    }

    #[test]
    fn ambiguous_session_id_multi_provider_dedups_slugs() {
        let err = AgsError::AmbiguousSessionId {
            session_id: "aaaa".to_string(),
            candidates: vec![
                Candidate {
                    provider: "codex".to_string(),
                    path: PathBuf::from("/tmp/rollout-1-aaaa.jsonl"),
                },
                Candidate {
                    provider: "codex".to_string(),
                    path: PathBuf::from("/tmp/rollout-2-aaaa.jsonl"),
                },
                Candidate {
                    provider: "claude-code".to_string(),
                    path: PathBuf::from("/tmp/aaaa.jsonl"),
                },
            ],
        };
        let msg = err.to_string();
        assert!(
            msg.contains("found in multiple providers: codex, claude-code"),
            "msg: {msg}"
        );
        assert!(!msg.contains("codex, codex"), "msg: {msg}");
    }

    #[test]
    fn unknown_provider_alias_display() {
        let err = AgsError::UnknownProviderAlias {
            alias: "xyz".to_string(),
            known_aliases: vec!["cc".to_string(), "cod".to_string(), "gmi".to_string()],
        };
        let msg = err.to_string();
        assert!(msg.contains("xyz"));
        assert!(msg.contains("cc"));
        assert!(msg.contains("cod"));
        assert!(msg.contains("gmi"));
    }

    #[test]
    fn provider_unavailable_display() {
        let err = AgsError::ProviderUnavailable {
            provider: "gemini".to_string(),
            reason: "binary not found in PATH".to_string(),
            evidence: vec!["which gemini: not found".to_string()],
        };
        let msg = err.to_string();
        assert!(msg.contains("gemini"));
        assert!(msg.contains("binary not found"));
    }

    #[test]
    fn session_read_error_display() {
        let err = AgsError::SessionReadError {
            path: PathBuf::from("/home/.codex/session.jsonl"),
            provider: "codex".to_string(),
            detail: "invalid JSON at line 5".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("codex"));
        assert!(msg.contains("session.jsonl"));
        assert!(msg.contains("invalid JSON at line 5"));
    }

    #[test]
    fn session_write_error_display() {
        let err = AgsError::SessionWriteError {
            path: PathBuf::from("/home/.claude/output.jsonl"),
            provider: "claude-code".to_string(),
            detail: "permission denied".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("claude-code"));
        assert!(msg.contains("output.jsonl"));
        assert!(msg.contains("permission denied"));
    }

    #[test]
    fn session_conflict_display() {
        let err = AgsError::SessionConflict {
            session_id: "existing-id".to_string(),
            existing_path: PathBuf::from("/home/.claude/existing.jsonl"),
        };
        let msg = err.to_string();
        assert!(msg.contains("existing.jsonl"));
        assert!(msg.contains("--force"));
        assert!(msg.contains(".bak"));
    }

    #[test]
    fn validation_error_display() {
        let err = AgsError::ValidationError {
            errors: vec!["no messages".to_string(), "missing user role".to_string()],
            warnings: vec!["missing workspace".to_string()],
            info: vec!["tool calls present".to_string()],
        };
        let msg = err.to_string();
        assert!(msg.contains("no messages"));
        assert!(msg.contains("missing user role"));
        // Warnings and info are not in the Display output, only errors.
        assert!(
            !msg.contains("missing workspace"),
            "Display should only show errors, not warnings"
        );
    }

    #[test]
    fn verify_failed_display() {
        let err = AgsError::VerifyFailed {
            provider: "gemini".to_string(),
            written_paths: vec![PathBuf::from("/tmp/session.json")],
            detail: "message count mismatch: expected 10, got 8".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("gemini"));
        assert!(msg.contains("bug in ags"));
        assert!(msg.contains("message count mismatch"));
    }
}
