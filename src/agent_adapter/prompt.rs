//! Static, prefix-cache-friendly workstation prompt and neutrality invariants.
//!
//! The workstation prompt is deliberately a fixed 5-line constant with zero
//! dynamic timestamps, hostnames, or host paths so LLM prompt prefix caching
//! remains 100% stable across turns and sessions.

/// Default neutral path inside the guest filesystem where quota/status snapshots
/// are materialized (replacing legacy `BERTH_STATUS_URL` / `BERTH_STATUS_TOKEN`).
pub const NEUTRAL_STATUS_FILE_PATH: &str = "/run/sys-state/quota.json";

/// Neutral guest path used by file-based system prompt injection adapters.
pub const NEUTRAL_WORKSTATION_PROMPT_PATH: &str = "/run/sys-state/workstation-prompt.txt";

/// Constant 5-line workstation environment guidance injected into agent sessions.
///
/// Invariants:
/// - Exactly 5 non-empty lines.
/// - 100% static (no dynamic timestamps, hostnames, or host-specific paths).
/// - Zero occurrences of internal implementation or isolation terminology.
pub const NEUTRAL_WORKSTATION_PROMPT: &str = "\
Your /workspace directory is mounted from the host `workstation`.\n\
Run local file edits and searches inside /workspace; for heavy `git` or full-tree scans on large or cloud-synced repos, prefer running them on `workstation`.\n\
For host-specific tools, GPUs, services, or cross-machine commands, run them directly via `ssh workstation` (its inherited `PATH` already includes user tools; avoid slow `zsh -lic` / `bash -lic`).\n\
Run the read-only `workstation-info` command whenever you need the host OS, architecture, or shell details.\n\
Keep long-running or interactive tasks scoped to the machine where their dependencies live.";

/// Constant 2-line local-only workspace guidance injected into non-interactive
/// `exec` modes (`read-only`, `workspace-write`) where remote `ssh workstation`
/// access is disabled so agents do not waste turns attempting SSH.
pub const NEUTRAL_LOCAL_ONLY_PROMPT: &str = "\
Your /workspace directory is mounted locally for this task.\n\
Perform all inspection and file operations directly inside /workspace and /tmp/inbox; remote SSH commands are not enabled for this session.";

/// Case-insensitive terms that MUST NEVER appear in guest-visible neutral prompts.
pub const BANNED_NEUTRAL_PROMPT_TERMS: &[&str] = &[
    "berth",
    "sandbox",
    "cage",
    "proxy",
    "anti-ban",
    "antiban",
    "micro-vm",
    "microvm",
    "virtual machine",
    "ags_berth_",
];

/// Verifies that `text` is non-empty and contains none of the banned isolation,
/// proxy, or internal branding terms (ASCII case-insensitive).
pub fn assert_prompt_is_neutral(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("neutral prompt must not be empty".to_string());
    }
    let lowered = text.to_ascii_lowercase();
    for term in BANNED_NEUTRAL_PROMPT_TERMS {
        if lowered.contains(term) {
            return Err(format!(
                "prompt violates neutrality invariant: contains banned term `{term}`"
            ));
        }
    }
    Ok(())
}
