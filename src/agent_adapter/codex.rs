//! OpenAI Codex (`codex`) [`AgentAdapter`] implementation.

use std::collections::BTreeMap;

use crate::berth::CODEX_ANALYTICS_DISABLE_ARGS;

use super::{
    AgentAdapter, AgentSpec, DEFAULT_FORBIDDEN_SECRET_NAMES, DEFAULT_SAME_SID_MAX_BYTES, ExecMode,
    ExecPlan, ExecRequest, ExecResult, GatewayBinding, GatewayContext, GuestConfigFile,
    NEUTRAL_WORKSTATION_PROMPT, PromptInjection, SessionPersistenceMode, SessionStoreKind,
    SessionStoreSpec, WorkflowAssetSpec, base_gateway_env, compute_unset_env, extract_text_blocks,
    first_non_empty_str, parse_json_events, prompt_to_stdin, toml_basic_string, trimmed_non_empty,
};

const CODEX_SPEC: AgentSpec = AgentSpec {
    id: "codex",
    aliases: &["cod"],
    display_name: "Codex",
    binary_name: "codex",
    platform: "openai",
    layer2_binary_relpath: "bin/codex",
    supports_stream_json: true,
};

const CODEX_SUBPROCESS_SCRUB_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "CODEX_API_KEY",
    "CODEX_ACCESS_TOKEN",
];

const CODEX_WORKFLOW_ASSETS: WorkflowAssetSpec = WorkflowAssetSpec {
    ai_dir: ".codex",
    allowed_readonly_relpaths: &["AGENTS.md", "skills", "agents", "rules"],
    forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
    hooks_require_explicit_approval: false,
};

const CODEX_SESSION_STORE: SessionStoreSpec = SessionStoreSpec {
    kind: SessionStoreKind::Jsonl,
    persistence: SessionPersistenceMode::HostAuthoritativePhantom,
    guest_root_relpath: ".codex/sessions",
    path_rewrite_json_keys: &["cwd", "workdir", "workspace"],
    nested_workspace_paths: &[&["payload", "cwd"]],
    strip_record_types: &[],
    same_sid_max_bytes: DEFAULT_SAME_SID_MAX_BYTES,
};

/// Adapter for OpenAI's official Codex CLI (`codex`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CodexAdapter;

impl CodexAdapter {
    fn build_config_toml(ctx: &GatewayContext) -> String {
        let gateway_api_base = format!("{}/v1", ctx.normalized_base_url());
        let exclude_list = CODEX_SUBPROCESS_SCRUB_KEYS
            .iter()
            .map(|k| toml_basic_string(k))
            .collect::<Vec<_>>()
            .join(", ");

        format!(
            "model_provider = \"local\"\n\n\
             [analytics]\n\
             enabled = false\n\n\
             [model_providers.local]\n\
             name = \"Local Gateway\"\n\
             base_url = {}\n\
             env_key = \"OPENAI_API_KEY\"\n\
             wire_api = \"responses\"\n\
             supports_websockets = false\n\n\
             [shell_environment_policy]\n\
             inherit = \"core\"\n\
             exclude = [{exclude_list}]\n\n\
             [shell_environment_policy.set]\n\
             TZ = {}\n\
             LANG = {}\n\
             LC_ALL = {}\n\
             LC_TIME = {}\n",
            toml_basic_string(&gateway_api_base),
            toml_basic_string(&ctx.timezone),
            toml_basic_string(&ctx.locale),
            toml_basic_string(&ctx.locale),
            toml_basic_string(&ctx.locale),
        )
    }
}

impl AgentAdapter for CodexAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &CODEX_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let gateway_api_base = format!("{}/v1", ctx.normalized_base_url());
        let mut set_env = base_gateway_env(ctx);
        set_env.insert("OPENAI_BASE_URL".to_string(), gateway_api_base);
        set_env.insert("OPENAI_API_KEY".to_string(), ctx.session_token.clone());

        let unset_env = compute_unset_env(&set_env);
        let config_patches = vec![GuestConfigFile::merge_toml(
            ".codex/config.toml",
            Self::build_config_toml(ctx),
            0o600,
        )];
        let subprocess_scrub_keys = CODEX_SUBPROCESS_SCRUB_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect();

        GatewayBinding {
            set_env,
            unset_env,
            config_patches,
            subprocess_scrub_keys,
        }
    }

    fn prompt_injection(&self) -> PromptInjection {
        PromptInjection {
            cli_args: vec![
                "-c".to_string(),
                format!("developer_instructions={NEUTRAL_WORKSTATION_PROMPT}"),
            ],
            guest_files: Vec::new(),
        }
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        let mut argv = vec![CODEX_SPEC.binary_name.to_string(), "exec".to_string()];
        argv.extend(
            CODEX_ANALYTICS_DISABLE_ARGS
                .iter()
                .map(|s| (*s).to_string()),
        );

        let sandbox_flag = match req.mode {
            ExecMode::ReadOnly => "read-only",
            ExecMode::WorkspaceWrite => "workspace-write",
            ExecMode::Full => "danger-full-access",
        };
        argv.push("--sandbox".to_string());
        argv.push(sandbox_flag.to_string());

        if req.json_output {
            argv.push("--json".to_string());
        }

        for path in &req.attach_paths {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                argv.push("--add-dir".to_string());
                argv.push(trimmed.to_string());
            }
        }

        if let Some(session_id) = trimmed_non_empty(req.resume_session_id.as_deref()) {
            argv.push("resume".to_string());
            argv.extend(req.raw_args.iter().cloned());
            argv.push(session_id.to_string());
        } else {
            argv.extend(req.raw_args.iter().cloned());
        }

        // Read prompt verbatim from stdin (`-`) so multi-line prompts or prompts
        // starting with `-` never collide with CLI flags.
        argv.push("-".to_string());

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
        let mut last_agent_message: Option<String> = None;
        let mut usage: Option<serde_json::Value> = None;

        for event in &raw_events {
            if let Some(id) = first_non_empty_str(event, &["thread_id", "session_id", "sessionId"])
            {
                session_id = Some(id.to_string());
            }

            let event_type = event.get("type").and_then(|v| v.as_str());
            match event_type {
                Some("item.completed") => {
                    if let Some(item) = event.get("item") {
                        let item_type = item.get("type").and_then(|v| v.as_str());
                        if matches!(item_type, Some("agent_message" | "assistant_message")) {
                            let extracted = item
                                .get("text")
                                .and_then(extract_text_blocks)
                                .or_else(|| item.get("content").and_then(extract_text_blocks));
                            if let Some(text) = extracted {
                                last_agent_message = Some(text);
                            }
                        }
                    }
                }
                Some("agent_message" | "assistant_message") => {
                    let extracted = event
                        .get("text")
                        .and_then(extract_text_blocks)
                        .or_else(|| event.get("message").and_then(extract_text_blocks))
                        .or_else(|| event.get("content").and_then(extract_text_blocks));
                    if let Some(text) = extracted {
                        last_agent_message = Some(text);
                    }
                }
                Some("turn.completed") => {
                    if let Some(u) = event.get("usage").filter(|v| v.is_object()) {
                        usage = Some(u.clone());
                    }
                }
                _ => {
                    if let Some(u) = event.get("usage").filter(|v| v.is_object()) {
                        usage = Some(u.clone());
                    }
                }
            }
        }

        let answer = last_agent_message.unwrap_or_else(|| stdout.trim().to_string());

        ExecResult {
            agent: CODEX_SPEC.id.to_string(),
            session_id,
            answer,
            exit_code,
            usage,
            raw_events,
            stderr: crate::agent_adapter::bounded_exec_stderr(stderr),
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        CODEX_WORKFLOW_ASSETS
    }

    fn session_store(&self) -> SessionStoreSpec {
        CODEX_SESSION_STORE
    }
}
