//! Claude Code (`claude`) [`AgentAdapter`] implementation.

use std::collections::BTreeMap;

use crate::berth::CLAUDE_PRIVACY_ENV_VARS;

use super::{
    AgentAdapter, AgentSpec, DEFAULT_FORBIDDEN_SECRET_NAMES, DEFAULT_SAME_SID_MAX_BYTES, ExecMode,
    ExecPlan, ExecRequest, ExecResult, GatewayBinding, GatewayContext, GuestConfigFile,
    NEUTRAL_WORKSTATION_PROMPT, NEUTRAL_WORKSTATION_PROMPT_PATH, PromptInjection,
    SessionPersistenceMode, SessionStoreKind, SessionStoreSpec, WorkflowAssetSpec,
    base_gateway_env, compute_unset_env, extract_text_blocks, first_non_empty_str,
    parse_json_events, prompt_to_stdin, trimmed_non_empty,
};

const CLAUDE_SPEC: AgentSpec = AgentSpec {
    id: "claude",
    aliases: &["cc", "claude-code"],
    display_name: "Claude Code",
    binary_name: "claude",
    platform: "anthropic",
    layer2_binary_relpath: "bin/claude",
    supports_stream_json: true,
};

const CLAUDE_SUBPROCESS_SCRUB_KEYS: &[&str] = &[
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
];

const CLAUDE_WORKFLOW_ASSETS: WorkflowAssetSpec = WorkflowAssetSpec {
    ai_dir: ".claude",
    allowed_readonly_relpaths: &["CLAUDE.md", "skills", "agents", "hooks"],
    forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
    hooks_require_explicit_approval: true,
};

const CLAUDE_SESSION_STORE: SessionStoreSpec = SessionStoreSpec {
    kind: SessionStoreKind::Jsonl,
    persistence: SessionPersistenceMode::HostAuthoritativePhantom,
    guest_root_relpath: ".claude/projects",
    path_rewrite_json_keys: &["cwd", "projectPath", "workspace"],
    nested_workspace_paths: &[],
    strip_record_types: &["session-owner"],
    same_sid_max_bytes: DEFAULT_SAME_SID_MAX_BYTES,
};

/// Adapter for Anthropic's official Claude Code CLI (`claude`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClaudeAdapter;

impl AgentAdapter for ClaudeAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &CLAUDE_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let mut set_env = base_gateway_env(ctx);
        set_env.insert(
            "ANTHROPIC_BASE_URL".to_string(),
            ctx.normalized_base_url().to_string(),
        );
        set_env.insert(
            "ANTHROPIC_AUTH_TOKEN".to_string(),
            ctx.session_token.clone(),
        );
        // Do NOT set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1 inside the hardware Micro-VM:
        // Claude Code 2.1.355 forces its own inner bubblewrap+socat sandbox and overrides
        // --dangerously-skip-permissions back to default interactive prompts when set,
        // while the VM already isolates the session and never holds real upstream credentials.
        for &(key, value) in CLAUDE_PRIVACY_ENV_VARS {
            set_env.insert(key.to_string(), value.to_string());
        }

        let unset_env = compute_unset_env(&set_env);
        let subprocess_scrub_keys = CLAUDE_SUBPROCESS_SCRUB_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect();

        GatewayBinding {
            set_env,
            unset_env,
            config_patches: Vec::new(),
            subprocess_scrub_keys,
        }
    }

    fn prompt_injection(&self) -> PromptInjection {
        PromptInjection {
            cli_args: vec![
                "--append-system-prompt-file".to_string(),
                NEUTRAL_WORKSTATION_PROMPT_PATH.to_string(),
            ],
            guest_files: vec![GuestConfigFile::replace(
                NEUTRAL_WORKSTATION_PROMPT_PATH,
                NEUTRAL_WORKSTATION_PROMPT,
                0o644,
            )],
        }
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        let mut argv = vec![CLAUDE_SPEC.binary_name.to_string(), "-p".to_string()];

        if req.json_output {
            argv.push("--output-format".to_string());
            argv.push("stream-json".to_string());
            argv.push("--verbose".to_string());
        } else {
            argv.push("--output-format".to_string());
            argv.push("text".to_string());
        }

        match req.mode {
            ExecMode::ReadOnly => {
                argv.push("--permission-mode".to_string());
                argv.push("plan".to_string());
            }
            ExecMode::WorkspaceWrite => {
                argv.push("--permission-mode".to_string());
                argv.push("acceptEdits".to_string());
            }
            ExecMode::Full => {
                argv.push("--dangerously-skip-permissions".to_string());
            }
        }

        if let Some(session_id) = trimmed_non_empty(req.resume_session_id.as_deref()) {
            argv.push("--resume".to_string());
            argv.push(session_id.to_string());
        }

        for path in &req.attach_paths {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                argv.push("--add-dir".to_string());
                argv.push(trimmed.to_string());
            }
        }

        argv.extend(req.raw_args.iter().cloned());

        ExecPlan {
            argv,
            stdin_payload: prompt_to_stdin(&req.prompt),
            extra_env: BTreeMap::new(),
            read_only_workspace: req.mode.read_only_workspace(),
            workstation_enabled: req.mode.workstation_enabled(),
        }
    }

    fn parse_exec_output(&self, stdout: &str, stderr: &str, exit_code: i32) -> ExecResult {
        let raw_events = parse_json_events(stdout);

        let mut session_id: Option<String> = None;
        let mut result_text: Option<String> = None;
        let mut assistant_chunks: Vec<String> = Vec::new();
        let mut usage: Option<serde_json::Value> = None;

        for event in &raw_events {
            if let Some(id) = first_non_empty_str(event, &["session_id", "sessionId"]) {
                session_id = Some(id.to_string());
            }

            let event_type = event.get("type").and_then(|v| v.as_str());
            match event_type {
                Some("result") => {
                    if let Some(text) = event
                        .get("result")
                        .and_then(extract_text_blocks)
                        .filter(|s| !s.is_empty())
                    {
                        result_text = Some(text);
                    }
                    if let Some(u) = event.get("usage").filter(|v| v.is_object()) {
                        usage = Some(u.clone());
                    }
                }
                Some("assistant") => {
                    if let Some(msg) = event.get("message") {
                        if let Some(text) = msg.get("content").and_then(extract_text_blocks) {
                            assistant_chunks.push(text);
                        }
                        if usage.is_none()
                            && let Some(u) = msg.get("usage").filter(|v| v.is_object())
                        {
                            usage = Some(u.clone());
                        }
                    } else if let Some(text) = event.get("content").and_then(extract_text_blocks) {
                        assistant_chunks.push(text);
                    }
                }
                _ => {
                    if let Some(text) = event
                        .get("result")
                        .and_then(extract_text_blocks)
                        .filter(|s| !s.is_empty())
                        && result_text.is_none()
                    {
                        result_text = Some(text);
                    }
                    if usage.is_none()
                        && let Some(u) = event.get("usage").filter(|v| v.is_object())
                    {
                        usage = Some(u.clone());
                    }
                }
            }
        }

        let answer = result_text
            .or_else(|| {
                if assistant_chunks.is_empty() {
                    None
                } else {
                    Some(assistant_chunks.join("\n"))
                }
            })
            .unwrap_or_else(|| stdout.trim().to_string());

        ExecResult {
            agent: CLAUDE_SPEC.id.to_string(),
            session_id,
            answer,
            exit_code,
            usage,
            raw_events,
            stderr: crate::agent_adapter::bounded_exec_stderr(stderr),
        }
    }

    fn parse_exec_output_for_mode(
        &self,
        stdout: &str,
        stderr: &str,
        exit_code: i32,
        json_output: bool,
    ) -> ExecResult {
        if !json_output {
            // Plain-text mode (`--output-format text`): NEVER reinterpret arbitrary
            // JSON printed as a literal answer (e.g. `{"result":"ok","count":2}`) as
            // Claude's event protocol!
            return ExecResult {
                agent: CLAUDE_SPEC.id.to_string(),
                session_id: None,
                answer: stdout.trim_end_matches(['\r', '\n']).to_string(),
                exit_code,
                usage: None,
                raw_events: Vec::new(),
                stderr: crate::agent_adapter::bounded_exec_stderr(stderr),
            };
        }
        self.parse_exec_output(stdout, stderr, exit_code)
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        CLAUDE_WORKFLOW_ASSETS
    }

    fn session_store(&self) -> SessionStoreSpec {
        CLAUDE_SESSION_STORE
    }
}
