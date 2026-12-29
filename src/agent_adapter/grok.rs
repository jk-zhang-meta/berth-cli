//! Grok Build (`grok`) [`AgentAdapter`] implementation.

use std::collections::BTreeMap;

use super::{
    AgentAdapter, AgentSpec, DEFAULT_FORBIDDEN_SECRET_NAMES, DEFAULT_SAME_SID_MAX_BYTES, ExecMode,
    ExecPlan, ExecRequest, ExecResult, GatewayBinding, GatewayContext, NEUTRAL_WORKSTATION_PROMPT,
    PromptInjection, SessionPersistenceMode, SessionStoreKind, SessionStoreSpec, WorkflowAssetSpec,
    base_gateway_env, compute_unset_env, extract_text_blocks, first_non_empty_str,
    parse_json_events, prompt_to_stdin, trimmed_non_empty,
};

const GROK_SPEC: AgentSpec = AgentSpec {
    id: "grok",
    aliases: &["xai"],
    display_name: "Grok Build",
    binary_name: "grok",
    platform: "grok",
    layer2_binary_relpath: "bin/grok",
    supports_stream_json: true,
};

const GROK_SUBPROCESS_SCRUB_KEYS: &[&str] = &[
    "GROK_XAI_API_BASE_URL",
    "GROK_BASE_URL",
    "XAI_BASE_URL",
    "XAI_API_KEY",
    "GROK_API_KEY",
];

const GROK_WORKFLOW_ASSETS: WorkflowAssetSpec = WorkflowAssetSpec {
    ai_dir: ".grok",
    allowed_readonly_relpaths: &["skills", "rules"],
    forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
    hooks_require_explicit_approval: false,
};

const GROK_SESSION_STORE: SessionStoreSpec = SessionStoreSpec {
    kind: SessionStoreKind::Jsonl,
    persistence: SessionPersistenceMode::HostAuthoritativePhantom,
    guest_root_relpath: ".grok/sessions",
    path_rewrite_json_keys: &["cwd", "workspace"],
    nested_workspace_paths: &[],
    strip_record_types: &[],
    same_sid_max_bytes: DEFAULT_SAME_SID_MAX_BYTES,
};

/// Adapter for xAI's official Grok Build CLI (`grok`).
#[derive(Debug, Clone, Copy, Default)]
pub struct GrokAdapter;

impl AgentAdapter for GrokAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &GROK_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let gateway_api_base = format!("{}/v1", ctx.normalized_base_url());
        let mut set_env = base_gateway_env(ctx);
        // Official `grok 1.0.97+` reads `GROK_XAI_API_BASE_URL` (NOT `GROK_BASE_URL` alone).
        set_env.insert(
            "GROK_XAI_API_BASE_URL".to_string(),
            gateway_api_base.clone(),
        );
        set_env.insert("XAI_BASE_URL".to_string(), gateway_api_base.clone());
        set_env.insert("GROK_BASE_URL".to_string(), gateway_api_base);
        set_env.insert("XAI_API_KEY".to_string(), ctx.session_token.clone());
        set_env.insert("GROK_API_KEY".to_string(), ctx.session_token.clone());

        let unset_env = compute_unset_env(&set_env);
        let subprocess_scrub_keys = GROK_SUBPROCESS_SCRUB_KEYS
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
                "--rules".to_string(),
                NEUTRAL_WORKSTATION_PROMPT.to_string(),
            ],
            guest_files: Vec::new(),
        }
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        let mut argv = vec![GROK_SPEC.binary_name.to_string(), "-p".to_string()];

        argv.push("--output-format".to_string());
        if req.json_output {
            argv.push("streaming-json".to_string());
        } else {
            argv.push("plain".to_string());
        }

        let permission_mode = match req.mode {
            ExecMode::ReadOnly => "plan",
            ExecMode::WorkspaceWrite => "acceptEdits",
            ExecMode::Full => "bypassPermissions",
        };
        argv.push("--permission-mode".to_string());
        argv.push(permission_mode.to_string());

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
        let mut final_result: Option<String> = None;
        let mut chunks: Vec<String> = Vec::new();
        let mut usage: Option<serde_json::Value> = None;

        for event in &raw_events {
            if let Some(id) = first_non_empty_str(event, &["session_id", "sessionId"]) {
                session_id = Some(id.to_string());
            } else if let Some(id) = event
                .get("params")
                .and_then(|p| first_non_empty_str(p, &["sessionId", "session_id"]))
            {
                session_id = Some(id.to_string());
            }

            // Handle ACP `session/update` streaming chunks if emitted.
            if let Some(update) = event.get("params").and_then(|p| p.get("update"))
                && update.get("sessionUpdate").and_then(|v| v.as_str())
                    == Some("agent_message_chunk")
                && let Some(text) = update.get("content").and_then(extract_text_blocks)
            {
                chunks.push(text);
            }

            let event_type = event.get("type").and_then(|v| v.as_str());
            match event_type {
                Some("result") => {
                    let extracted = event
                        .get("result")
                        .and_then(extract_text_blocks)
                        .or_else(|| event.get("text").and_then(extract_text_blocks))
                        .or_else(|| event.get("output").and_then(extract_text_blocks));
                    if let Some(text) = extracted {
                        final_result = Some(text);
                    }
                }
                Some("assistant" | "message" | "text" | "delta") => {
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
                    if event.get("role").and_then(|v| v.as_str()) == Some("assistant")
                        && let Some(text) = event.get("content").and_then(extract_text_blocks)
                    {
                        chunks.push(text);
                    } else if final_result.is_none()
                        && let Some(text) = event
                            .get("result")
                            .and_then(extract_text_blocks)
                            .or_else(|| event.get("response").and_then(extract_text_blocks))
                    {
                        final_result = Some(text);
                    }
                }
            }

            if let Some(u) = event.get("usage").filter(|v| v.is_object()) {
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
            agent: GROK_SPEC.id.to_string(),
            session_id,
            answer,
            exit_code,
            usage,
            raw_events,
            stderr: crate::agent_adapter::bounded_exec_stderr(stderr),
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        GROK_WORKFLOW_ASSETS
    }

    fn session_store(&self) -> SessionStoreSpec {
        GROK_SESSION_STORE
    }
}
