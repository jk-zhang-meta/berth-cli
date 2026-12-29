//! Antigravity CLI (`agy`) [`AgentAdapter`] implementation.

use std::collections::BTreeMap;

use super::{
    AgentAdapter, AgentSpec, DEFAULT_FORBIDDEN_SECRET_NAMES, DEFAULT_SAME_SID_MAX_BYTES, ExecMode,
    ExecPlan, ExecRequest, ExecResult, GatewayBinding, GatewayContext, GuestConfigFile,
    NEUTRAL_WORKSTATION_PROMPT, PromptInjection, SessionPersistenceMode, SessionStoreKind,
    SessionStoreSpec, WorkflowAssetSpec, base_gateway_env, compute_unset_env, extract_text_blocks,
    first_non_empty_str, parse_json_events, prompt_to_stdin, trimmed_non_empty,
};

const AGY_SPEC: AgentSpec = AgentSpec {
    id: "agy",
    aliases: &["antigravity"],
    display_name: "Antigravity CLI",
    binary_name: "agy",
    platform: "antigravity",
    layer2_binary_relpath: "bin/agy",
    supports_stream_json: true,
};

const AGY_RULE_RELPATH: &str = ".gemini/config/rules/workstation.md";

const AGY_SUBPROCESS_SCRUB_KEYS: &[&str] = &[
    "AGY_LLM_GATEWAY_URL",
    "AGY_LLM_GATEWAY_API_KEY",
    "GEMINI_API_BASE",
    "GOOGLE_GEMINI_BASE_URL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
];

const AGY_WORKFLOW_ASSETS: WorkflowAssetSpec = WorkflowAssetSpec {
    ai_dir: ".gemini",
    allowed_readonly_relpaths: &[
        "GEMINI.md",
        "config",
        "antigravity-cli/skills",
        "antigravity-cli/rules",
    ],
    forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
    hooks_require_explicit_approval: false,
};

const AGY_SESSION_STORE: SessionStoreSpec = SessionStoreSpec {
    kind: SessionStoreKind::SqliteOnlineBackup,
    persistence: SessionPersistenceMode::GuestAuthoritativeMirror,
    guest_root_relpath: ".gemini/antigravity-cli",
    path_rewrite_json_keys: &["workspace", "workspace_path", "cwd"],
    nested_workspace_paths: &[],
    strip_record_types: &[],
    same_sid_max_bytes: DEFAULT_SAME_SID_MAX_BYTES,
};

/// Adapter for Google's Antigravity CLI (`agy`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AgyAdapter;

impl AgentAdapter for AgyAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &AGY_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let base = ctx.normalized_base_url().to_string();
        let mut set_env = base_gateway_env(ctx);
        set_env.insert("AGY_LLM_GATEWAY_URL".to_string(), base.clone());
        set_env.insert(
            "AGY_LLM_GATEWAY_API_KEY".to_string(),
            ctx.session_token.clone(),
        );
        set_env.insert("GEMINI_API_BASE".to_string(), base.clone());
        set_env.insert("GOOGLE_GEMINI_BASE_URL".to_string(), base);
        set_env.insert("GEMINI_API_KEY".to_string(), ctx.session_token.clone());

        let unset_env = compute_unset_env(&set_env);
        let subprocess_scrub_keys = AGY_SUBPROCESS_SCRUB_KEYS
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
        let content = format!("---\ntrigger: always_on\n---\n\n{NEUTRAL_WORKSTATION_PROMPT}\n");
        PromptInjection {
            cli_args: Vec::new(),
            guest_files: vec![GuestConfigFile::replace(AGY_RULE_RELPATH, content, 0o644)],
        }
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        let mut argv = vec![AGY_SPEC.binary_name.to_string(), "-p".to_string()];

        argv.push("--output-format".to_string());
        if req.json_output {
            argv.push("stream-json".to_string());
        } else {
            argv.push("text".to_string());
        }

        match req.mode {
            ExecMode::ReadOnly => {
                argv.push("--mode".to_string());
                argv.push("plan".to_string());
            }
            ExecMode::WorkspaceWrite => {
                argv.push("--mode".to_string());
                argv.push("accept-edits".to_string());
            }
            ExecMode::Full => {
                argv.push("--dangerously-skip-permissions".to_string());
            }
        }

        if let Some(session_id) = trimmed_non_empty(req.resume_session_id.as_deref()) {
            argv.push("--conversation".to_string());
            argv.push(session_id.to_string());
        }

        if req.timeout_secs > 0 {
            argv.push("--print-timeout".to_string());
            argv.push(format!("{}s", req.timeout_secs));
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
        let mut final_result: Option<String> = None;
        let mut chunks: Vec<String> = Vec::new();
        let mut usage: Option<serde_json::Value> = None;

        for event in &raw_events {
            if let Some(id) = first_non_empty_str(
                event,
                &[
                    "conversation_id",
                    "conversationId",
                    "session_id",
                    "sessionId",
                ],
            ) {
                session_id = Some(id.to_string());
            } else if let Some(id) = event
                .get("conversation")
                .and_then(|c| first_non_empty_str(c, &["id", "conversation_id"]))
            {
                session_id = Some(id.to_string());
            }

            let event_type = event.get("type").and_then(|v| v.as_str());
            match event_type {
                Some("result") => {
                    let extracted = event
                        .get("result")
                        .and_then(extract_text_blocks)
                        .or_else(|| event.get("response").and_then(extract_text_blocks))
                        .or_else(|| event.get("text").and_then(extract_text_blocks));
                    if let Some(text) = extracted {
                        final_result = Some(text);
                    }
                }
                Some("assistant" | "model" | "message" | "text" | "delta") => {
                    let extracted = event
                        .get("message")
                        .and_then(|m| m.get("content"))
                        .and_then(extract_text_blocks)
                        .or_else(|| event.get("content").and_then(extract_text_blocks))
                        .or_else(|| event.get("delta").and_then(extract_text_blocks))
                        .or_else(|| event.get("text").and_then(extract_text_blocks));
                    if let Some(text) = extracted {
                        chunks.push(text);
                    }
                }
                _ => {
                    if final_result.is_none()
                        && let Some(text) = event
                            .get("result")
                            .and_then(extract_text_blocks)
                            .or_else(|| event.get("response").and_then(extract_text_blocks))
                            .or_else(|| event.get("answer").and_then(extract_text_blocks))
                    {
                        final_result = Some(text);
                    }
                }
            }

            if let Some(u) = event
                .get("usage")
                .or_else(|| event.get("usageMetadata"))
                .filter(|v| v.is_object())
            {
                usage = Some(u.clone());
            }
        }

        let answer = final_result
            .or_else(|| {
                if chunks.is_empty() {
                    None
                } else {
                    Some(chunks.join(""))
                }
            })
            .unwrap_or_else(|| stdout.trim().to_string());

        ExecResult {
            agent: AGY_SPEC.id.to_string(),
            session_id,
            answer,
            exit_code,
            usage,
            raw_events,
            stderr: crate::agent_adapter::bounded_exec_stderr(stderr),
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        AGY_WORKFLOW_ASSETS
    }

    fn session_store(&self) -> SessionStoreSpec {
        AGY_SESSION_STORE
    }
}
