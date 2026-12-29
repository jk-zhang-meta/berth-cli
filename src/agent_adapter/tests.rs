//! Security, neutrality, parsing, execution-mode, and extensibility tests
//! for the [`crate::agent_adapter`] subsystem.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;

fn sample_ctx() -> GatewayContext {
    GatewayContext::new(
        "http://127.0.0.1:43120/",
        "ephemeral-session-token-0123456789abcdef",
        "America/Los_Angeles",
        "en_US.UTF-8",
        "US",
    )
}

#[test]
fn registry_resolves_all_builtin_agents_and_aliases_case_insensitively() {
    let registry = AgentRegistry::builtin();
    let specs = registry.list();
    let ids: Vec<&str> = specs.iter().map(|s| s.id).collect();
    assert_eq!(ids, vec!["claude", "codex", "agy", "grok"]);

    for (query, expected) in [
        ("claude", "claude"),
        ("CC", "claude"),
        ("claude-code", "claude"),
        ("codex", "codex"),
        ("cod", "codex"),
        ("agy", "agy"),
        ("Antigravity", "agy"),
        ("grok", "grok"),
        ("xai", "grok"),
        ("  XAI  ", "grok"),
    ] {
        let resolved = registry
            .resolve(query)
            .unwrap_or_else(|| panic!("expected `{query}` to resolve to `{expected}`"));
        assert_eq!(resolved.spec().id, expected);
    }

    assert!(registry.resolve("").is_none());
    assert!(registry.resolve("   ").is_none());
    assert!(registry.resolve("unknown-agent").is_none());
}

#[test]
fn neutral_workstation_prompt_is_exact_5_lines_static_and_clean() {
    let lines: Vec<&str> = NEUTRAL_WORKSTATION_PROMPT.lines().collect();
    assert_eq!(lines.len(), 5, "prompt must be exactly 5 lines");
    assert_eq!(
        NEUTRAL_WORKSTATION_PROMPT.split('\n').count(),
        5,
        "prompt must have no trailing blank line"
    );
    for (idx, line) in lines.iter().enumerate() {
        assert!(
            !line.trim().is_empty(),
            "line {} must be non-empty",
            idx + 1
        );
    }

    assert_prompt_is_neutral(NEUTRAL_WORKSTATION_PROMPT).expect("neutral prompt must pass");
    assert!(NEUTRAL_WORKSTATION_PROMPT.contains("/workspace"));
    assert!(NEUTRAL_WORKSTATION_PROMPT.contains("the host `workstation`"));
    assert!(NEUTRAL_WORKSTATION_PROMPT.contains("the host OS, architecture, or shell details"));
    assert!(NEUTRAL_WORKSTATION_PROMPT.contains("the machine where their dependencies live"));
    assert!(!NEUTRAL_WORKSTATION_PROMPT.contains("remote host"));
    assert!(!NEUTRAL_WORKSTATION_PROMPT.contains("remote OS"));
    assert!(NEUTRAL_WORKSTATION_PROMPT.contains("ssh workstation"));
    assert!(NEUTRAL_WORKSTATION_PROMPT.contains("workstation-info"));

    // Byte-identical across repeated references / injections (prefix-cache invariant).
    let registry = AgentRegistry::builtin();
    for spec in registry.list() {
        let adapter = registry.resolve(spec.id).unwrap();
        let first = adapter.prompt_injection();
        let second = adapter.prompt_injection();
        assert_eq!(
            first, second,
            "prompt injection for `{}` must be byte-identical across calls",
            spec.id
        );
        for arg in &first.cli_args {
            assert_prompt_is_neutral(arg).unwrap_or_else(|e| {
                panic!("cli_arg for `{}` failed neutrality check: {e}", spec.id)
            });
        }
        for file in &first.guest_files {
            assert_prompt_is_neutral(&file.guest_path).unwrap_or_else(|e| {
                panic!(
                    "guest_path `{}` for `{}` failed neutrality check: {e}",
                    file.guest_path, spec.id
                )
            });
            assert_prompt_is_neutral(&file.content).unwrap_or_else(|e| {
                panic!(
                    "guest file content `{}` for `{}` failed neutrality check: {e}",
                    file.guest_path, spec.id
                )
            });
        }
    }

    // Negative checks on assert_prompt_is_neutral.
    for forbidden in [
        "",
        "   ",
        "Running inside Berth workspace",
        "This sandbox isolates network",
        "Inside the cage environment",
        "Routed through loopback proxy",
        "Anti-ban protection active",
        "Hosted in a micro-vm guest",
        "Guest virtual machine helper",
    ] {
        assert!(
            assert_prompt_is_neutral(forbidden).is_err(),
            "expected neutrality check to reject: `{forbidden}`"
        );
    }
}

#[test]
fn zero_berth_env_vars_emitted_by_any_adapter() {
    let registry = AgentRegistry::builtin();
    let ctx = sample_ctx();
    assert_eq!(ctx.status_file_path, NEUTRAL_STATUS_FILE_PATH);
    assert_eq!(NEUTRAL_STATUS_FILE_PATH, "/run/sys-state/quota.json");

    for spec in registry.list() {
        let adapter = registry.resolve(spec.id).unwrap();
        let binding = adapter.gateway_binding(&ctx);
        binding
            .assert_clean_env()
            .unwrap_or_else(|e| panic!("adapter `{}` leaked env: {e}", spec.id));

        for key in binding.set_env.keys() {
            let upper = key.to_ascii_uppercase();
            assert!(
                !upper.starts_with("BERTH_") && !upper.starts_with("AGS_BERTH_"),
                "adapter `{}` must NEVER emit `{key}`",
                spec.id
            );
        }

        // Legacy Berth env vars must be explicitly stripped via unset_env.
        assert!(
            binding.unset_env.iter().any(|k| k == "BERTH_STATUS_URL"),
            "adapter `{}` must unset BERTH_STATUS_URL",
            spec.id
        );
        assert!(
            binding.unset_env.iter().any(|k| k == "BERTH_LEASE_TOKEN"),
            "adapter `{}` must unset BERTH_LEASE_TOKEN",
            spec.id
        );
        assert!(
            binding
                .unset_env
                .iter()
                .any(|k| k == "AGS_BERTH_LEASE_TOKEN"),
            "adapter `{}` must unset AGS_BERTH_LEASE_TOKEN",
            spec.id
        );

        // Exec plans must also never emit BERTH_* / AGS_BERTH_*.
        for mode in [ExecMode::ReadOnly, ExecMode::WorkspaceWrite, ExecMode::Full] {
            let mut req = ExecRequest::new("hello");
            req.mode = mode;
            let plan = adapter.build_exec_plan(&req);
            for key in plan.extra_env.keys() {
                assert!(
                    !is_forbidden_berth_env_key(key),
                    "adapter `{}` exec plan leaked `{key}`",
                    spec.id
                );
            }
        }
    }

    // Negative check on GatewayBinding::assert_clean_env.
    let mut dirty = GatewayBinding::default();
    dirty
        .set_env
        .insert("BERTH_STATUS_URL".to_string(), "http://127.0.0.1".into());
    assert!(dirty.assert_clean_env().is_err());

    let mut dirty_ags = GatewayBinding::default();
    dirty_ags
        .set_env
        .insert("AGS_BERTH_CAGE_TZ".to_string(), "UTC".into());
    assert!(dirty_ags.assert_clean_env().is_err());
}

#[test]
fn claude_gateway_prompt_and_assets_contracts() {
    let adapter = ClaudeAdapter;
    let ctx = sample_ctx();

    let binding = adapter.gateway_binding(&ctx);
    assert_eq!(
        binding
            .set_env
            .get("ANTHROPIC_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:43120")
    );
    assert_eq!(
        binding
            .set_env
            .get("ANTHROPIC_AUTH_TOKEN")
            .map(String::as_str),
        Some("ephemeral-session-token-0123456789abcdef")
    );
    assert!(
        !binding
            .set_env
            .contains_key("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"),
        "hardware Micro-VM must not force Claude's nested bwrap sandbox via CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"
    );
    assert_eq!(
        binding
            .set_env
            .get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        binding.set_env.get("DISABLE_TELEMETRY").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        binding
            .set_env
            .get("DISABLE_ERROR_REPORTING")
            .map(String::as_str),
        Some("1")
    );
    assert!(
        binding
            .subprocess_scrub_keys
            .iter()
            .any(|k| k == "ANTHROPIC_AUTH_TOKEN")
    );

    let prompt = adapter.prompt_injection();
    assert_eq!(
        prompt.cli_args,
        vec![
            "--append-system-prompt-file",
            "/run/sys-state/workstation-prompt.txt"
        ]
    );
    assert_eq!(prompt.guest_files.len(), 1);
    assert_eq!(
        prompt.guest_files[0].guest_path,
        "/run/sys-state/workstation-prompt.txt"
    );
    assert_eq!(prompt.guest_files[0].content, NEUTRAL_WORKSTATION_PROMPT);

    let assets = adapter.workflow_assets();
    assert_eq!(assets.ai_dir, ".claude");
    assert!(assets.hooks_require_explicit_approval);
    assert_eq!(
        assets.allowed_readonly_relpaths,
        &["CLAUDE.md", "skills", "agents", "hooks"]
    );

    let store = adapter.session_store();
    assert_eq!(store.kind, SessionStoreKind::Jsonl);
    assert_eq!(store.guest_root_relpath, ".claude/projects");
}

#[test]
fn codex_gateway_toml_prompt_and_assets_contracts() {
    let adapter = CodexAdapter;
    let ctx = sample_ctx();

    let binding = adapter.gateway_binding(&ctx);
    assert_eq!(
        binding.set_env.get("OPENAI_API_KEY").map(String::as_str),
        Some("ephemeral-session-token-0123456789abcdef")
    );
    assert_eq!(
        binding.set_env.get("OPENAI_BASE_URL").map(String::as_str),
        Some("http://127.0.0.1:43120/v1")
    );

    assert_eq!(binding.config_patches.len(), 1);
    let patch = &binding.config_patches[0];
    assert_eq!(patch.guest_path, ".codex/config.toml");
    assert_eq!(patch.write_mode, GuestFileWriteMode::MergeToml);
    assert!(!patch.content.to_ascii_lowercase().contains("berth"));

    let parsed: toml::Table =
        toml::from_str(&patch.content).expect("codex config.toml patch must be valid TOML");
    assert_eq!(
        parsed.get("model_provider").and_then(|v| v.as_str()),
        Some("local")
    );
    assert_eq!(
        parsed
            .get("model_providers")
            .and_then(|v| v.get("local"))
            .and_then(|v| v.get("base_url"))
            .and_then(|v| v.as_str()),
        Some("http://127.0.0.1:43120/v1")
    );
    assert_eq!(
        parsed
            .get("model_providers")
            .and_then(|v| v.get("local"))
            .and_then(|v| v.get("supports_websockets"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    let policy = parsed
        .get("shell_environment_policy")
        .expect("must include shell_environment_policy");
    assert_eq!(policy.get("inherit").and_then(|v| v.as_str()), Some("core"));
    let excluded: Vec<&str> = policy
        .get("exclude")
        .and_then(|v| v.as_array())
        .expect("exclude array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(excluded.contains(&"OPENAI_API_KEY"));
    assert!(excluded.contains(&"OPENAI_BASE_URL"));

    let prompt = adapter.prompt_injection();
    assert_eq!(prompt.cli_args.len(), 2);
    assert_eq!(prompt.cli_args[0], "-c");
    assert_eq!(
        prompt.cli_args[1],
        format!("developer_instructions={NEUTRAL_WORKSTATION_PROMPT}")
    );

    let assets = adapter.workflow_assets();
    assert_eq!(assets.ai_dir, ".codex");
    assert!(!assets.hooks_require_explicit_approval);
    assert_eq!(
        assets.allowed_readonly_relpaths,
        &["AGENTS.md", "skills", "agents", "rules"]
    );

    let store = adapter.session_store();
    assert_eq!(store.kind, SessionStoreKind::Jsonl);
    assert_eq!(store.guest_root_relpath, ".codex/sessions");
}

#[test]
fn agy_gateway_prompt_and_assets_contracts() {
    let adapter = AgyAdapter;
    let ctx = sample_ctx();

    let binding = adapter.gateway_binding(&ctx);
    for key in [
        "AGY_LLM_GATEWAY_URL",
        "GEMINI_API_BASE",
        "GOOGLE_GEMINI_BASE_URL",
    ] {
        assert_eq!(
            binding.set_env.get(key).map(String::as_str),
            Some("http://127.0.0.1:43120")
        );
    }
    for key in ["AGY_LLM_GATEWAY_API_KEY", "GEMINI_API_KEY"] {
        assert_eq!(
            binding.set_env.get(key).map(String::as_str),
            Some("ephemeral-session-token-0123456789abcdef")
        );
    }

    let prompt = adapter.prompt_injection();
    assert!(prompt.cli_args.is_empty());
    assert_eq!(prompt.guest_files.len(), 1);
    assert_eq!(
        prompt.guest_files[0].guest_path,
        ".gemini/config/rules/workstation.md"
    );
    assert!(
        prompt.guest_files[0]
            .content
            .starts_with("---\ntrigger: always_on\n---\n")
    );
    assert!(
        prompt.guest_files[0]
            .content
            .contains(NEUTRAL_WORKSTATION_PROMPT)
    );

    let assets = adapter.workflow_assets();
    assert_eq!(assets.ai_dir, ".gemini");
    assert_eq!(
        assets.allowed_readonly_relpaths,
        &[
            "GEMINI.md",
            "config",
            "antigravity-cli/skills",
            "antigravity-cli/rules"
        ]
    );

    let store = adapter.session_store();
    assert_eq!(store.kind, SessionStoreKind::SqliteOnlineBackup);
    assert_eq!(store.guest_root_relpath, ".gemini/antigravity-cli");
}

#[test]
fn grok_gateway_emits_grok_xai_api_base_url_and_prompt_rules() {
    let adapter = GrokAdapter;
    let ctx = sample_ctx();

    let binding = adapter.gateway_binding(&ctx);
    assert_eq!(
        binding
            .set_env
            .get("GROK_XAI_API_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:43120/v1")
    );
    assert_eq!(
        binding.set_env.get("XAI_API_KEY").map(String::as_str),
        Some("ephemeral-session-token-0123456789abcdef")
    );
    assert_eq!(
        binding.set_env.get("GROK_API_KEY").map(String::as_str),
        Some("ephemeral-session-token-0123456789abcdef")
    );
    assert!(
        binding
            .subprocess_scrub_keys
            .iter()
            .any(|k| k == "GROK_XAI_API_BASE_URL")
    );

    let prompt = adapter.prompt_injection();
    assert_eq!(prompt.cli_args, vec!["--rules", NEUTRAL_WORKSTATION_PROMPT]);
    assert!(prompt.guest_files.is_empty());

    let assets = adapter.workflow_assets();
    assert_eq!(assets.ai_dir, ".grok");
    assert_eq!(assets.allowed_readonly_relpaths, &["skills", "rules"]);

    let store = adapter.session_store();
    assert_eq!(store.kind, SessionStoreKind::Jsonl);
    assert_eq!(store.guest_root_relpath, ".grok/sessions");
}

#[test]
fn exec_modes_and_raw_args_passthrough_enforced_across_all_adapters() {
    let registry = AgentRegistry::builtin();
    let raw = vec![
        "--model".to_string(),
        "custom-model".to_string(),
        "--effort".to_string(),
        "high".to_string(),
    ];

    for spec in registry.list() {
        let adapter = registry.resolve(spec.id).unwrap();

        // ReadOnly (default) enforces read_only_workspace=true & workstation_enabled=false.
        let mut ro_req = ExecRequest::new("Summarize README.md");
        ro_req.json_output = true;
        ro_req.raw_args = raw.clone();
        let ro_plan = adapter.build_exec_plan(&ro_req);
        assert!(
            ro_plan.read_only_workspace,
            "{}: ReadOnly must set read_only_workspace=true",
            spec.id
        );
        assert!(
            !ro_plan.workstation_enabled,
            "{}: ReadOnly must set workstation_enabled=false",
            spec.id
        );
        assert_eq!(ro_plan.argv[0], spec.binary_name);
        assert_eq!(
            ro_plan.stdin_payload.as_deref(),
            Some("Summarize README.md")
        );
        for flag in &raw {
            assert!(
                ro_plan.argv.contains(flag),
                "{}: raw_args item `{flag}` missing from argv {:?}",
                spec.id,
                ro_plan.argv
            );
        }

        // WorkspaceWrite allows local workspace edits but keeps workstation disabled.
        let mut ww_req = ExecRequest::new("Fix typo");
        ww_req.mode = ExecMode::WorkspaceWrite;
        let ww_plan = adapter.build_exec_plan(&ww_req);
        assert!(!ww_plan.read_only_workspace);
        assert!(!ww_plan.workstation_enabled);

        // Full enables both workspace writes and workstation commands.
        let mut full_req = ExecRequest::new("Run GPU benchmark");
        full_req.mode = ExecMode::Full;
        full_req.resume_session_id = Some("sess-42".to_string());
        full_req.attach_paths = vec!["/mnt/ext/data".to_string()];
        let full_plan = adapter.build_exec_plan(&full_req);
        assert!(!full_plan.read_only_workspace);
        assert!(full_plan.workstation_enabled);
        assert!(full_plan.argv.iter().any(|a| a == "sess-42"));
        assert!(full_plan.argv.iter().any(|a| a == "/mnt/ext/data"));
    }

    // Adapter-specific permission flags spot checks.
    let claude_ro = ClaudeAdapter.build_exec_plan(&ExecRequest::new("hi"));
    assert!(
        claude_ro
            .argv
            .windows(2)
            .any(|w| w == ["--permission-mode", "plan"])
    );
    let mut claude_full_req = ExecRequest::new("hi");
    claude_full_req.mode = ExecMode::Full;
    assert!(
        ClaudeAdapter
            .build_exec_plan(&claude_full_req)
            .argv
            .iter()
            .any(|a| a == "--dangerously-skip-permissions")
    );

    let mut codex_resume = ExecRequest::new("continue");
    codex_resume.resume_session_id = Some("thr-99".to_string());
    codex_resume.json_output = true;
    codex_resume.raw_args = vec!["--ephemeral".to_string()];
    let codex_plan = CodexAdapter.build_exec_plan(&codex_resume);
    assert!(
        codex_plan
            .argv
            .windows(2)
            .any(|w| w == ["--sandbox", "read-only"])
    );
    assert!(codex_plan.argv.iter().any(|a| a == "--json"));
    assert!(
        codex_plan
            .argv
            .windows(4)
            .any(|w| w == ["resume", "--ephemeral", "thr-99", "-"])
    );
}

#[test]
fn parsers_handle_valid_json_stream_and_malformed_fallback_gracefully() {
    // 1. Claude stream-json
    let claude_stream = concat!(
        "not json warning line\n",
        r#"{"type":"system","subtype":"init","session_id":"cc-001"}"#,
        "\n",
        r#"{"type":"assistant","session_id":"cc-001","message":{"role":"assistant","content":[{"type":"text","text":"Draft"}]}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","session_id":"cc-001","result":"Final Claude answer","usage":{"input_tokens":120,"output_tokens":34}}"#,
        "\n"
    );
    let cc_res = ClaudeAdapter.parse_exec_output(claude_stream, "", 0);
    assert_eq!(cc_res.agent, "claude");
    assert_eq!(cc_res.session_id.as_deref(), Some("cc-001"));
    assert_eq!(cc_res.answer, "Final Claude answer");
    assert_eq!(cc_res.exit_code, 0);
    assert_eq!(cc_res.raw_events.len(), 3);
    assert_eq!(
        cc_res
            .usage
            .as_ref()
            .and_then(|u| u.get("output_tokens"))
            .and_then(|v| v.as_u64()),
        Some(34)
    );

    // 2. Codex JSONL
    let codex_stream = concat!(
        r#"{"type":"thread.started","thread_id":"cod-777"}"#,
        "\n",
        "{broken json line\n",
        r#"{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"Codex final reply"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":500,"output_tokens":88}}"#,
        "\n"
    );
    let cod_res = CodexAdapter.parse_exec_output(codex_stream, "", 0);
    assert_eq!(cod_res.agent, "codex");
    assert_eq!(cod_res.session_id.as_deref(), Some("cod-777"));
    assert_eq!(cod_res.answer, "Codex final reply");
    assert_eq!(cod_res.raw_events.len(), 3);
    assert_eq!(
        cod_res
            .usage
            .as_ref()
            .and_then(|u| u.get("input_tokens"))
            .and_then(|v| v.as_u64()),
        Some(500)
    );

    // 3. Agy stream-json
    let agy_stream = concat!(
        r#"{"type":"assistant","conversation_id":"agy-900","delta":"Hello "}"#,
        "\n",
        r#"{"type":"result","conversation_id":"agy-900","result":"Hello Antigravity","usage":{"total_tokens":42}}"#,
        "\n"
    );
    let agy_res = AgyAdapter.parse_exec_output(agy_stream, "", 0);
    assert_eq!(agy_res.agent, "agy");
    assert_eq!(agy_res.session_id.as_deref(), Some("agy-900"));
    assert_eq!(agy_res.answer, "Hello Antigravity");
    assert_eq!(agy_res.raw_events.len(), 2);

    // 4. Grok streaming-json (including ACP chunk shape)
    let grok_stream = concat!(
        r#"{"method":"session/update","params":{"sessionId":"grk-555","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Grok "}}}}"#,
        "\n",
        r#"{"method":"session/update","params":{"sessionId":"grk-555","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"rocks"}}}}"#,
        "\n"
    );
    let grk_res = GrokAdapter.parse_exec_output(grok_stream, "", 0);
    assert_eq!(grk_res.agent, "grok");
    assert_eq!(grk_res.session_id.as_deref(), Some("grk-555"));
    assert_eq!(grk_res.answer, "Grok rocks");
    assert_eq!(grk_res.raw_events.len(), 2);

    // 5. Malformed / plain-text fallback across ALL adapters
    let registry = AgentRegistry::builtin();
    for spec in registry.list() {
        let adapter = registry.resolve(spec.id).unwrap();
        let fallback = adapter.parse_exec_output("  plain text answer {not-json  \n", "warn", 1);
        assert_eq!(fallback.agent, spec.id);
        assert_eq!(fallback.exit_code, 1);
        assert_eq!(fallback.session_id, None);
        assert_eq!(fallback.answer, "plain text answer {not-json");
        assert!(fallback.raw_events.is_empty());
    }
}

/// Mock 5th agent proving zero-friction extensibility of the [`AgentAdapter`] seam
/// without touching any existing adapter or adding any `match agent_name`.
struct MockOpenCodeAdapter;

const MOCK_OPENCODE_SPEC: AgentSpec = AgentSpec {
    id: "opencode",
    aliases: &["oc", "open-code"],
    display_name: "OpenCode",
    binary_name: "opencode",
    platform: "openai",
    layer2_binary_relpath: "bin/opencode",
    supports_stream_json: true,
};

impl AgentAdapter for MockOpenCodeAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &MOCK_OPENCODE_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let mut set_env = base_gateway_env(ctx);
        set_env.insert(
            "OPENAI_BASE_URL".to_string(),
            format!("{}/v1", ctx.normalized_base_url()),
        );
        set_env.insert("OPENAI_API_KEY".to_string(), ctx.session_token.clone());
        let unset_env = compute_unset_env(&set_env);
        GatewayBinding {
            set_env,
            unset_env,
            config_patches: Vec::new(),
            subprocess_scrub_keys: vec![
                "OPENAI_API_KEY".to_string(),
                "OPENAI_BASE_URL".to_string(),
            ],
        }
    }

    fn prompt_injection(&self) -> PromptInjection {
        PromptInjection {
            cli_args: vec![
                "--instructions-file".to_string(),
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
        let mut argv = vec!["opencode".to_string(), "run".to_string()];
        if req.json_output {
            argv.push("--format".to_string());
            argv.push("json".to_string());
        }
        if let Some(id) = trimmed_non_empty(req.resume_session_id.as_deref()) {
            argv.push("--session".to_string());
            argv.push(id.to_string());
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

    fn parse_exec_output(&self, stdout: &str, _stderr: &str, exit_code: i32) -> ExecResult {
        let raw_events = parse_json_events(stdout);
        let session_id = raw_events
            .iter()
            .find_map(|e| first_non_empty_str(e, &["session_id"]))
            .map(str::to_string);
        let answer = raw_events
            .iter()
            .rev()
            .find_map(|e| e.get("text").and_then(extract_text_blocks))
            .unwrap_or_else(|| stdout.trim().to_string());
        ExecResult {
            agent: MOCK_OPENCODE_SPEC.id.to_string(),
            session_id,
            answer,
            exit_code,
            usage: None,
            raw_events,
            stderr: None,
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        WorkflowAssetSpec {
            ai_dir: ".opencode",
            allowed_readonly_relpaths: &["AGENTS.md", "skills"],
            forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
            hooks_require_explicit_approval: false,
        }
    }

    fn session_store(&self) -> SessionStoreSpec {
        SessionStoreSpec {
            kind: SessionStoreKind::SqliteOnlineBackup,
            persistence: SessionPersistenceMode::GuestAuthoritativeMirror,
            guest_root_relpath: ".local/share/opencode",
            path_rewrite_json_keys: &["cwd", "directory"],
            nested_workspace_paths: &[],
            strip_record_types: &[],
            same_sid_max_bytes: DEFAULT_SAME_SID_MAX_BYTES,
        }
    }
}

#[test]
fn mock_fifth_agent_registers_and_exercises_full_seam() {
    let mut registry = AgentRegistry::builtin();
    registry
        .register(Arc::new(MockOpenCodeAdapter))
        .expect("registering mock 5th agent must succeed");

    assert_eq!(registry.list().len(), 5);
    let adapter = registry
        .resolve("oc")
        .expect("must resolve 5th agent by alias");
    assert_eq!(adapter.spec().id, "opencode");

    let binding = adapter.gateway_binding(&sample_ctx());
    binding.assert_clean_env().expect("5th agent must be clean");
    assert_eq!(
        binding.set_env.get("OPENAI_BASE_URL").map(String::as_str),
        Some("http://127.0.0.1:43120/v1")
    );

    let mut req = ExecRequest::new("Explain this crate");
    req.json_output = true;
    req.resume_session_id = Some("oc-123".to_string());
    req.raw_args = vec!["--model".to_string(), "gpt-5".to_string()];
    let plan = adapter.build_exec_plan(&req);
    assert!(plan.read_only_workspace);
    assert!(!plan.workstation_enabled);
    assert_eq!(
        plan.argv,
        vec![
            "opencode",
            "run",
            "--format",
            "json",
            "--session",
            "oc-123",
            "--model",
            "gpt-5"
        ]
    );

    let parsed = adapter.parse_exec_output(
        r#"{"session_id":"oc-123","text":"OpenCode works seamlessly"}"#,
        "",
        0,
    );
    assert_eq!(parsed.agent, "opencode");
    assert_eq!(parsed.session_id.as_deref(), Some("oc-123"));
    assert_eq!(parsed.answer, "OpenCode works seamlessly");

    let assets = adapter.workflow_assets();
    assert_eq!(assets.ai_dir, ".opencode");
    assert!(assets.forbidden_secret_names.contains(&"auth.json"));
}

#[test]
fn edge_cases_whitespace_inputs_timeouts_and_registry_dedup() {
    let mut registry = AgentRegistry::builtin();
    // Re-registering an existing ID replaces rather than duplicating.
    registry
        .register(Arc::new(ClaudeAdapter))
        .expect("re-registering existing canonical id without collisions must succeed");
    assert_eq!(registry.list().len(), 4);

    // Trailing slashes and surrounding whitespace are normalized cleanly.
    let ctx = GatewayContext::new(
        "  http://127.0.0.1:43120///  ",
        "tok",
        "UTC",
        "C.UTF-8",
        "US",
    );
    assert_eq!(ctx.normalized_base_url(), "http://127.0.0.1:43120");
    assert_eq!(
        GrokAdapter
            .gateway_binding(&ctx)
            .set_env
            .get("GROK_XAI_API_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:43120/v1")
    );

    // Whitespace-only resume IDs, empty prompts, and blank attach paths do not emit broken flags.
    for spec in registry.list() {
        let adapter = registry.resolve(spec.id).unwrap();
        let req = ExecRequest {
            prompt: String::new(),
            mode: ExecMode::ReadOnly,
            resume_session_id: Some("   ".to_string()),
            json_output: false,
            attach_paths: vec![String::new(), "  ".to_string()],
            timeout_secs: 0,
            raw_args: Vec::new(),
        };
        let plan = adapter.build_exec_plan(&req);
        assert_eq!(plan.stdin_payload, None);
        assert!(!plan.argv.iter().any(|a| a == "--resume" || a == "resume"));
        assert!(!plan.argv.iter().any(|a| a == "--add-dir"));

        // All built-in adapters forbid all standard secret filenames.
        let assets = adapter.workflow_assets();
        for secret in DEFAULT_FORBIDDEN_SECRET_NAMES {
            assert!(
                assets.forbidden_secret_names.contains(secret),
                "{}: missing forbidden secret `{secret}`",
                spec.id
            );
        }
    }

    // Agy timeout flag emitted only when timeout_secs > 0.
    let mut agy_req = ExecRequest::new("check");
    agy_req.timeout_secs = 90;
    let agy_plan = AgyAdapter.build_exec_plan(&agy_req);
    assert!(
        agy_plan
            .argv
            .windows(2)
            .any(|w| w == ["--print-timeout", "90s"])
    );

    // Claude assistant-only fallback when stream stops before a `result` event.
    let partial_claude = concat!(
        r#"{"type":"system","subtype":"init","session_id":"cc-partial"}"#,
        "\n",
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Partial step 1"}],"usage":{"input_tokens":7}}}"#,
        "\n"
    );
    let partial_res = ClaudeAdapter.parse_exec_output(partial_claude, "", 1);
    assert_eq!(partial_res.session_id.as_deref(), Some("cc-partial"));
    assert_eq!(partial_res.answer, "Partial step 1");
    assert_eq!(partial_res.exit_code, 1);
    assert!(partial_res.usage.is_some());

    // Non-JSON text mode on Claude emits `--output-format text` (without `--verbose`).
    let claude_text = ClaudeAdapter.build_exec_plan(&ExecRequest::new("hello"));
    assert!(
        claude_text
            .argv
            .windows(2)
            .any(|w| w == ["--output-format", "text"])
    );
    assert!(!claude_text.argv.iter().any(|a| a == "--verbose"));
}

#[test]
fn parse_json_events_preserves_all_elements_of_multiline_json_array() {
    // Pretty-printed multiline JSON array with one compact object per line
    // separated by trailing commas; line-by-line parsing alone would parse only
    // the last object and silently lose earlier elements.
    let multiline_array = concat!(
        "[\n",
        "  {\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"cc-array-1\"},\n",
        "  {\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"Intermediate\"}]}},\n",
        "  {\"type\":\"result\",\"subtype\":\"success\",\"result\":\"Final array answer\",\"usage\":{\"input_tokens\":15,\"output_tokens\":9}}\n",
        "]\n"
    );

    let events = parse_json_events(multiline_array);
    assert_eq!(
        events.len(),
        3,
        "all multiline JSON array objects must be preserved"
    );
    assert_eq!(
        events[0].get("type").and_then(|v| v.as_str()),
        Some("system")
    );
    assert_eq!(
        events[1].get("type").and_then(|v| v.as_str()),
        Some("assistant")
    );
    assert_eq!(
        events[2].get("type").and_then(|v| v.as_str()),
        Some("result")
    );

    let parsed = ClaudeAdapter.parse_exec_output(multiline_array, "", 0);
    assert_eq!(parsed.raw_events.len(), 3);
    assert_eq!(parsed.session_id.as_deref(), Some("cc-array-1"));
    assert_eq!(parsed.answer, "Final array answer");
    assert_eq!(
        parsed
            .usage
            .as_ref()
            .and_then(|u| u.get("output_tokens"))
            .and_then(|v| v.as_u64()),
        Some(9)
    );

    // Single pretty-printed JSON object emits [obj].
    let pretty_obj = "{\n  \"type\": \"result\",\n  \"session_id\": \"cc-single\",\n  \"result\": \"Single object\"\n}\n";
    let obj_events = parse_json_events(pretty_obj);
    assert_eq!(obj_events.len(), 1);
    assert_eq!(
        obj_events[0].get("session_id").and_then(|v| v.as_str()),
        Some("cc-single")
    );

    // Whole-document parse failure falls back to line-delimited JSONL scanning.
    let jsonl = concat!(
        "{\"type\":\"system\",\"session_id\":\"cc-jsonl\"}\n",
        "malformed line\n",
        "{\"type\":\"result\",\"result\":\"From JSONL\"}\n"
    );
    let jsonl_events = parse_json_events(jsonl);
    assert_eq!(jsonl_events.len(), 2);
}

struct StubAdapter(&'static AgentSpec);

impl AgentAdapter for StubAdapter {
    fn spec(&self) -> &'static AgentSpec {
        self.0
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        GatewayBinding {
            set_env: base_gateway_env(ctx),
            unset_env: Vec::new(),
            config_patches: Vec::new(),
            subprocess_scrub_keys: Vec::new(),
        }
    }

    fn prompt_injection(&self) -> PromptInjection {
        PromptInjection::default()
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        ExecPlan {
            argv: vec![self.0.binary_name.to_string()],
            stdin_payload: prompt_to_stdin(&req.prompt),
            extra_env: BTreeMap::new(),
            read_only_workspace: req.mode.read_only_workspace(),
            workstation_enabled: req.mode.workstation_enabled(),
        }
    }

    fn parse_exec_output(&self, stdout: &str, _stderr: &str, exit_code: i32) -> ExecResult {
        ExecResult {
            agent: self.0.id.to_string(),
            session_id: None,
            answer: stdout.trim().to_string(),
            exit_code,
            usage: None,
            raw_events: Vec::new(),
            stderr: None,
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        WorkflowAssetSpec {
            ai_dir: ".stub",
            allowed_readonly_relpaths: &[],
            forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
            hooks_require_explicit_approval: false,
        }
    }

    fn session_store(&self) -> SessionStoreSpec {
        SessionStoreSpec {
            kind: SessionStoreKind::Jsonl,
            persistence: SessionPersistenceMode::HostAuthoritativePhantom,
            guest_root_relpath: ".stub/sessions",
            path_rewrite_json_keys: &[],
            nested_workspace_paths: &[],
            strip_record_types: &[],
            same_sid_max_bytes: DEFAULT_SAME_SID_MAX_BYTES,
        }
    }
}

#[test]
fn registry_rejects_collisions_and_allows_valid_same_id_replacement() {
    const COD_ID_COLLISION: AgentSpec = AgentSpec {
        id: "cod",
        aliases: &[],
        display_name: "Conflicting Cod",
        binary_name: "cod",
        platform: "custom",
        layer2_binary_relpath: "bin/cod",
        supports_stream_json: false,
    };
    const COD_UPPER_PADDED_COLLISION: AgentSpec = AgentSpec {
        id: "  COD  ",
        aliases: &[],
        display_name: "Conflicting Cod Padded",
        binary_name: "cod",
        platform: "custom",
        layer2_binary_relpath: "bin/cod",
        supports_stream_json: false,
    };
    const ALIAS_VS_ALIAS_COLLISION: AgentSpec = AgentSpec {
        id: "alt-agent",
        aliases: &["alt", "  XAI  "],
        display_name: "Alt Agent",
        binary_name: "alt",
        platform: "custom",
        layer2_binary_relpath: "bin/alt",
        supports_stream_json: false,
    };
    const ALIAS_VS_ID_COLLISION: AgentSpec = AgentSpec {
        id: "wrapper",
        aliases: &["CLAUDE"],
        display_name: "Wrapper",
        binary_name: "wrapper",
        platform: "custom",
        layer2_binary_relpath: "bin/wrapper",
        supports_stream_json: false,
    };
    const BAD_CLAUDE_REPLACEMENT: AgentSpec = AgentSpec {
        id: "claude",
        aliases: &["cc", "cod"],
        display_name: "Bad Claude Replacement",
        binary_name: "claude",
        platform: "anthropic",
        layer2_binary_relpath: "bin/claude",
        supports_stream_json: true,
    };
    const GOOD_CLAUDE_REPLACEMENT: AgentSpec = AgentSpec {
        id: "  CLAUDE  ",
        aliases: &["CC", "claude-v2"],
        display_name: "Claude Custom",
        binary_name: "claude",
        platform: "anthropic",
        layer2_binary_relpath: "bin/claude",
        supports_stream_json: true,
    };
    const EMPTY_ID_SPEC: AgentSpec = AgentSpec {
        id: "   ",
        aliases: &[],
        display_name: "Empty",
        binary_name: "empty",
        platform: "custom",
        layer2_binary_relpath: "bin/empty",
        supports_stream_json: false,
    };
    const EMPTY_ALIAS_SPEC: AgentSpec = AgentSpec {
        id: "custom-a",
        aliases: &["   "],
        display_name: "Empty Alias",
        binary_name: "custom-a",
        platform: "custom",
        layer2_binary_relpath: "bin/custom-a",
        supports_stream_json: false,
    };
    const SELF_DUP_SPEC: AgentSpec = AgentSpec {
        id: "custom-b",
        aliases: &["cb", " CB "],
        display_name: "Self Dup",
        binary_name: "custom-b",
        platform: "custom",
        layer2_binary_relpath: "bin/custom-b",
        supports_stream_json: false,
    };

    let mut registry = AgentRegistry::builtin();

    // 1. Canonical ID `"cod"` collides with Codex's alias `"cod"`.
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&COD_ID_COLLISION))),
        Err(RegistryError::IdentifierCollision {
            adapter_id: "cod".to_string(),
            identifier: "cod".to_string(),
            existing_adapter_id: "codex".to_string(),
        })
    );
    assert_eq!(
        registry.register(Arc::new(StubAdapter(&COD_UPPER_PADDED_COLLISION))),
        Err(RegistryError::IdentifierCollision {
            adapter_id: "cod".to_string(),
            identifier: "cod".to_string(),
            existing_adapter_id: "codex".to_string(),
        })
    );
    assert_eq!(registry.list().len(), 4);
    assert_eq!(registry.resolve("cod").unwrap().spec().id, "codex");

    // 2. Alias-vs-alias collision (`"  XAI  "` collides with Grok's `"xai"`).
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&ALIAS_VS_ALIAS_COLLISION))),
        Err(RegistryError::IdentifierCollision {
            adapter_id: "alt-agent".to_string(),
            identifier: "xai".to_string(),
            existing_adapter_id: "grok".to_string(),
        })
    );
    assert!(registry.resolve("alt-agent").is_none());
    assert!(registry.resolve("alt").is_none());

    // 3. Alias-vs-canonical-ID collision (`"CLAUDE"` collides with Claude's canonical ID).
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&ALIAS_VS_ID_COLLISION))),
        Err(RegistryError::IdentifierCollision {
            adapter_id: "wrapper".to_string(),
            identifier: "claude".to_string(),
            existing_adapter_id: "claude".to_string(),
        })
    );

    // 4. Same-ID replacement is rejected if any alias collides with another adapter.
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&BAD_CLAUDE_REPLACEMENT))),
        Err(RegistryError::IdentifierCollision {
            adapter_id: "claude".to_string(),
            identifier: "cod".to_string(),
            existing_adapter_id: "codex".to_string(),
        })
    );
    assert_eq!(
        registry.resolve("claude-code").unwrap().spec().display_name,
        "Claude Code"
    );

    // 5. Empty id, empty alias, and self-duplicate aliases are rejected.
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&EMPTY_ID_SPEC))),
        Err(RegistryError::EmptyId)
    );
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&EMPTY_ALIAS_SPEC))),
        Err(RegistryError::EmptyAlias {
            adapter_id: "custom-a".to_string(),
        })
    );
    assert_eq!(
        registry.try_register(Arc::new(StubAdapter(&SELF_DUP_SPEC))),
        Err(RegistryError::DuplicateSelfIdentifier {
            adapter_id: "custom-b".to_string(),
            identifier: "cb".to_string(),
        })
    );

    // 6. Valid same-ID replacement succeeds without colliding with its own prior aliases.
    registry
        .try_register(Arc::new(StubAdapter(&GOOD_CLAUDE_REPLACEMENT)))
        .expect("valid same-ID replacement must succeed");
    assert_eq!(registry.list().len(), 4);
    assert_eq!(
        registry.resolve("claude").unwrap().spec().display_name,
        "Claude Custom"
    );
    assert_eq!(
        registry.resolve("cc").unwrap().spec().display_name,
        "Claude Custom"
    );
    assert_eq!(
        registry.resolve("claude-v2").unwrap().spec().display_name,
        "Claude Custom"
    );
    assert!(registry.resolve("claude-code").is_none());
}

#[test]
fn claude_adapter_microvm_gateway_binding_and_exec_modes_regression() {
    let adapter = ClaudeAdapter;
    let ctx = sample_ctx();
    let binding = adapter.gateway_binding(&ctx);

    // 1. Hardware Micro-VM must NEVER set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB and MUST
    //    explicitly clear it via unset_env so a caller's environment cannot smuggle it in.
    assert!(
        !binding
            .set_env
            .contains_key("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"),
        "ClaudeAdapter must not set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB inside Micro-VM"
    );
    assert!(
        binding
            .unset_env
            .iter()
            .any(|k| k == "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"),
        "ClaudeAdapter must explicitly unset CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"
    );

    // 2. Ephemeral loopback gateway binding (normalized base URL + session token).
    assert_eq!(
        binding
            .set_env
            .get("ANTHROPIC_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:43120")
    );
    assert_eq!(
        binding
            .set_env
            .get("ANTHROPIC_AUTH_TOKEN")
            .map(String::as_str),
        Some(ctx.session_token.as_str())
    );

    // 3. Zero HTTP_PROXY / HTTPS_PROXY or upstream OAuth/API credentials set, and all
    //    explicitly cleared via unset_env.
    for forbidden in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "GEMINI_API_KEY",
        "XAI_API_KEY",
    ] {
        assert!(
            !binding.set_env.contains_key(forbidden),
            "ClaudeAdapter must not set `{forbidden}` in set_env"
        );
        assert!(
            binding.unset_env.iter().any(|k| k == forbidden),
            "ClaudeAdapter must explicitly unset `{forbidden}`"
        );
    }

    // 4. All 3 ExecModes emit exact expected flags and workspace/workstation privileges.
    let mut ro_req = ExecRequest::new("inspect repo");
    ro_req.mode = ExecMode::ReadOnly;
    ro_req.json_output = false;
    let ro_plan = adapter.build_exec_plan(&ro_req);
    assert!(ro_plan.read_only_workspace);
    assert!(!ro_plan.workstation_enabled);
    assert_eq!(
        ro_plan.argv,
        vec![
            "claude",
            "-p",
            "--output-format",
            "text",
            "--permission-mode",
            "plan",
        ]
    );
    assert!(
        !ro_plan
            .argv
            .iter()
            .any(|a| a == "--dangerously-skip-permissions")
    );

    let mut ww_req = ExecRequest::new("patch file");
    ww_req.mode = ExecMode::WorkspaceWrite;
    ww_req.json_output = true;
    let ww_plan = adapter.build_exec_plan(&ww_req);
    assert!(!ww_plan.read_only_workspace);
    assert!(!ww_plan.workstation_enabled);
    assert_eq!(
        ww_plan.argv,
        vec![
            "claude",
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--permission-mode",
            "acceptEdits",
        ]
    );
    assert!(
        !ww_plan
            .argv
            .iter()
            .any(|a| a == "--dangerously-skip-permissions")
    );

    let mut full_req = ExecRequest::new("run full workflow");
    full_req.mode = ExecMode::Full;
    full_req.json_output = true;
    full_req.resume_session_id = Some("sess-99".to_string());
    full_req.attach_paths = vec!["/mnt/ext/inputs".to_string()];
    full_req.raw_args = vec!["--model".to_string(), "claude-sonnet-4-5".to_string()];
    let full_plan = adapter.build_exec_plan(&full_req);
    assert!(!full_plan.read_only_workspace);
    assert!(full_plan.workstation_enabled);
    assert_eq!(
        full_plan.argv,
        vec![
            "claude",
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--dangerously-skip-permissions",
            "--resume",
            "sess-99",
            "--add-dir",
            "/mnt/ext/inputs",
            "--model",
            "claude-sonnet-4-5",
        ]
    );
    assert!(!full_plan.argv.iter().any(|a| a == "--permission-mode"));
    assert_eq!(
        full_plan.stdin_payload.as_deref(),
        Some("run full workflow")
    );
}

#[test]
fn p1_50_claude_text_mode_preserves_json_like_stdout_verbatim() {
    let adapter = ClaudeAdapter;
    let raw_json_answer = r#"{"result":"ok","count":2}"#;

    let text_res = adapter.parse_exec_output_for_mode(raw_json_answer, "", 0, false);
    assert_eq!(
        text_res.answer, raw_json_answer,
        "plain-text mode MUST preserve literal JSON text verbatim instead of stripping fields"
    );

    let json_res = adapter.parse_exec_output_for_mode(raw_json_answer, "", 0, true);
    assert_eq!(
        json_res.answer, "ok",
        "JSON mode still decodes Claude envelope result field"
    );
}

#[test]
fn p1_51_agy_exec_resume_uses_conversation_flag() {
    let adapter = AgyAdapter;
    let mut req = ExecRequest::new("continue work");
    req.resume_session_id = Some("conv-42".to_string());
    let plan = adapter.build_exec_plan(&req);
    assert!(
        plan.argv
            .windows(2)
            .any(|w| w[0] == "--conversation" && w[1] == "conv-42"),
        "Agy exec resume MUST emit `--conversation <id>`, got {:?}",
        plan.argv
    );
    assert!(
        !plan.argv.iter().any(|a| a == "--resume"),
        "Agy exec resume MUST NOT emit unsupported `--resume` flag: {:?}",
        plan.argv
    );
}

#[test]
fn p1_53_all_adapters_surface_bounded_exec_stderr() {
    let long_stderr = format!("FATAL: {}", "x".repeat(12_000));
    let adapters: [(&str, &dyn AgentAdapter); 4] = [
        ("codex", &CodexAdapter),
        ("claude", &ClaudeAdapter),
        ("grok", &GrokAdapter),
        ("agy", &AgyAdapter),
    ];
    for (name, adapter) in adapters {
        let res = adapter.parse_exec_output_for_mode("", &long_stderr, 1, false);
        let err = res
            .stderr
            .as_deref()
            .expect("nonzero stderr must be surfaced in ExecResult.stderr");
        assert!(err.starts_with("FATAL: "));
        assert!(
            err.len() <= 8 * 1024 + 64,
            "{name} stderr must be bounded (got {} bytes)",
            err.len()
        );
    }
}
