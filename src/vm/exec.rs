//! Agent-agnostic non-interactive `ExecOrchestrator` (`berth exec`).
//!
//! Core guarantees:
//! - **ZERO `match agent`**: dispatches strictly through [`AgentRegistry`] and
//!   [`AgentAdapter`], so any 5th/6th agent works identically without touching
//!   orchestrator code.
//! - **Host-side recursion depth guard (`<= 2`)**: reads `_BERTH_HOST_CALL_DEPTH`
//!   exclusively on the host (depths `0`, `1`, `2` allowed; depth `>= 3`
//!   rejected fail-closed with [`VmError::RecursionLimitExceeded`]), propagates
//!   `next_depth` explicitly in host-child execution env (`host_child_env`), and
//!   NEVER leaks `_BERTH_HOST_CALL_DEPTH`, `BERTH_*`, or `AGS_BERTH_*` into the
//!   guest VM!
//! - **Per-account serialization with `--timeout`**: concurrent `berth exec`
//!   calls targeting the same `account_key` serialize cleanly on a per-account
//!   semaphore bounded by the call's timeout budget across queueing, VM
//!   acquisition, guest execution, and cancellation delivery.
//! - **Cancellation-safe session lease release**: an RAII drop guard guarantees
//!   external future cancellation still releases the [`VmSessionLease`] cleanly.
//! - **Cross-account full parallelism**: distinct accounts acquire independent
//!   semaphores and execute concurrently.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use tokio::sync::Semaphore;

use berth_protocol::{ChannelKind, ControlMessage, SyncedAssetFile};

use crate::agent_adapter::{
    AgentRegistry, ExecPlan, ExecRequest, ExecResult, GatewayBinding, GatewayContext,
    GuestConfigFile, NEUTRAL_LOCAL_ONLY_PROMPT, NEUTRAL_WORKSTATION_PROMPT, PromptInjection,
    is_forbidden_berth_env_key,
};
use crate::vm::backend::{AccountVmSpec, RegionalProfile, VmError, sha256_bytes_hex};
use crate::vm::manager::{VmManager, VmSessionLease};
use crate::vm::transport::GuestTransport;

/// Host-only environment variable tracking nested `berth exec` call depth.
/// MUST NEVER be forwarded into the guest VM environment!
pub const HOST_CALL_DEPTH_ENV: &str = "_BERTH_HOST_CALL_DEPTH";

/// Maximum permitted host recursion depth (`0 -> 1 -> 2` allowed; `>= 3` rejected).
pub const MAX_HOST_CALL_DEPTH: u32 = 2;

/// Default exec timeout when `ExecRequest::timeout_secs == 0`.
pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(300);

/// Raw process output returned by a guest execution driver prior to adapter parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Complete, sanitized guest launch payload compiled from an [`AgentAdapter`].
///
/// Carries:
/// - Full [`GatewayBinding`] (`set_env`, `unset_env`, `config_patches`,
///   `subprocess_scrub_keys`),
/// - Full [`PromptInjection`] (`cli_args` and ALL `guest_files`),
/// - Explicit host-only recursion propagation (`next_host_call_depth` &
///   `host_child_env`), strictly isolated from `guest_env`.
#[derive(Debug, Clone)]
pub struct CompiledExecInvocation {
    pub session_id: String,
    pub agent_id: String,
    pub guest_cwd: String,
    pub plan: ExecPlan,
    pub gateway_binding: GatewayBinding,
    pub prompt_injection: PromptInjection,
    pub guest_env: BTreeMap<String, String>,
    pub unset_env: Vec<String>,
    pub config_patches: Vec<GuestConfigFile>,
    pub subprocess_scrub_keys: Vec<String>,
    pub next_host_call_depth: u32,
    /// Host-only environment variables to apply when spawning host-side child
    /// processes (carries `_BERTH_HOST_CALL_DEPTH=<next_depth>`). MUST NEVER be
    /// forwarded into the guest VM!
    pub host_child_env: BTreeMap<String, String>,
    pub gateway_loopback_port: u16,
    pub session_token: String,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub strict_region: bool,
    pub workstation_host_os: Option<String>,
    pub workstation_host_arch: Option<String>,
    pub workstation_shell: Option<String>,
    pub workstation_mode: Option<String>,
    pub ephemeral_session_mount_relpath: Option<String>,
}

impl CompiledExecInvocation {
    /// Returns every guest file required by this session (`config_patches` +
    /// all `prompt_injection.guest_files`).
    pub fn all_guest_files(&self) -> Vec<&GuestConfigFile> {
        self.config_patches
            .iter()
            .chain(self.prompt_injection.guest_files.iter())
            .collect()
    }

    /// Builds the sanitized [`ControlMessage::StartSession`] contract message,
    /// honoring `unset_env`, `prompt_injection.cli_args`, and the primary prompt file.
    pub fn build_start_session_message(&self) -> ControlMessage {
        let prompt_file = self.prompt_injection.guest_files.first();
        let rewrite_prompt = |text: &str| -> String {
            if !self.plan.workstation_enabled && text.contains(NEUTRAL_WORKSTATION_PROMPT) {
                text.replace(NEUTRAL_WORKSTATION_PROMPT, NEUTRAL_LOCAL_ONLY_PROMPT)
            } else {
                text.to_string()
            }
        };
        let mut argv = self.plan.argv.clone();
        // Pin Codex's per-session loopback gateway port on argv (`-c`) so
        // concurrent exec/interactive Codex sessions sharing `/home/dev/.codex/config.toml`
        // inside one VM never redirect each other's API traffic!
        if self.agent_id == "codex"
            && !argv.is_empty()
            && self.gateway_loopback_port > 0
            && !has_codex_base_url_config_override(&argv)
        {
            let tail = argv.split_off(1);
            argv.push("-c".to_string());
            argv.push(format!(
                "model_providers.local.base_url=\"http://127.0.0.1:{}/v1\"",
                self.gateway_loopback_port
            ));
            argv.extend(tail);
        }
        if !self.prompt_injection.cli_args.is_empty() && !argv.is_empty() {
            let tail = argv.split_off(1);
            argv.extend(
                self.prompt_injection
                    .cli_args
                    .iter()
                    .map(|a| rewrite_prompt(a)),
            );
            argv.extend(tail);
        }

        let mut sanitized_env = self.guest_env.clone();
        for key in &self.unset_env {
            sanitized_env.remove(key);
        }
        sanitized_env.retain(|k, _| {
            !k.eq_ignore_ascii_case(HOST_CALL_DEPTH_ENV) && !is_forbidden_berth_env_key(k)
        });

        ControlMessage::StartSession {
            session_id: self.session_id.clone(),
            agent: self.agent_id.clone(),
            argv,
            env: sanitized_env,
            guest_cwd: self.guest_cwd.clone(),
            term: "dumb".to_string(),
            cols: 120,
            rows: 40,
            workstation_enabled: self.plan.workstation_enabled,
            read_only_workspace: self.plan.read_only_workspace,
            prompt_file_path: prompt_file.map(|f| f.guest_path.clone()),
            prompt_content: prompt_file.map(|f| rewrite_prompt(&f.content)),
            gateway_loopback_port: self.gateway_loopback_port,
            session_token: self.session_token.clone(),
            timezone: self.timezone.clone(),
            locale: self.locale.clone(),
            strict_region: self.strict_region,
            workstation_host_os: self.workstation_host_os.clone(),
            workstation_host_arch: self.workstation_host_arch.clone(),
            workstation_shell: self.workstation_shell.clone(),
            workstation_mode: self.workstation_mode.clone(),
            ephemeral_session_mount_relpath: self.ephemeral_session_mount_relpath.clone(),
        }
    }

    /// Builds an accompanying [`ControlMessage::WorkflowAssetSync`] carrying all
    /// [`GatewayBinding::config_patches`] and any additional or home-relative
    /// [`PromptInjection::guest_files`] not covered by `StartSession.prompt_file_path`.
    pub fn build_session_files_sync_message(&self) -> Option<ControlMessage> {
        let mut files = Vec::new();
        for patch in &self.config_patches {
            files.push(guest_config_file_to_synced_asset(patch));
        }
        for (idx, prompt_file) in self.prompt_injection.guest_files.iter().enumerate() {
            // Primary absolute prompt file (e.g. `/run/sys-state/workstation-prompt.txt`)
            // is delivered directly in `StartSession`; sync all additional prompt files
            // as well as any relative guest-home prompt/rule files.
            if idx == 0 && prompt_file.guest_path.starts_with('/') {
                continue;
            }
            if !self.plan.workstation_enabled
                && prompt_file.content.contains(NEUTRAL_WORKSTATION_PROMPT)
            {
                let mut adjusted = prompt_file.clone();
                adjusted.content = adjusted
                    .content
                    .replace(NEUTRAL_WORKSTATION_PROMPT, NEUTRAL_LOCAL_ONLY_PROMPT);
                files.push(guest_config_file_to_synced_asset(&adjusted));
            } else {
                files.push(guest_config_file_to_synced_asset(prompt_file));
            }
        }
        if files.is_empty() {
            return None;
        }
        // Config-only session patch message (contains no host workflow asset tree):
        // mark `truncated: true` so guestd NEVER prunes previously managed host skills!
        Some(ControlMessage::WorkflowAssetSync {
            session_id: self.session_id.clone(),
            generation: 1,
            files,
            truncated: Some(true),
        })
    }
}

/// Returns `true` when `argv` already contains an explicit Codex `-c`/`--config`
/// override for `model_providers.local.base_url`.
pub fn has_codex_base_url_config_override(argv: &[String]) -> bool {
    let mut i = 0usize;
    while i < argv.len() {
        let arg = argv[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(arg, "-c" | "--config") {
            if let Some(val) = argv.get(i + 1)
                && val
                    .trim_start()
                    .starts_with("model_providers.local.base_url=")
            {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--config=")
            .or_else(|| arg.strip_prefix("-c="))
            .or_else(|| arg.strip_prefix("-c"))
            && val
                .trim_start()
                .starts_with("model_providers.local.base_url=")
        {
            return true;
        }
        i += 1;
    }
    false
}

fn guest_config_file_to_synced_asset(file: &GuestConfigFile) -> SyncedAssetFile {
    let raw = file.content.as_bytes();
    SyncedAssetFile {
        rel_path: file.guest_path.trim_start_matches('/').to_string(),
        sha256_hex: sha256_bytes_hex(raw),
        mode: Some(file.mode),
        data_b64: BASE64.encode(raw),
    }
}

/// Builds the explicit host-child environment map carrying `_BERTH_HOST_CALL_DEPTH`.
pub fn host_child_env_with_depth(next_depth: u32) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(HOST_CALL_DEPTH_ENV.to_string(), next_depth.to_string());
    env
}

/// Applies `next_depth` explicitly to a host-side child `std::process::Command`.
pub fn apply_host_child_depth_env(cmd: &mut std::process::Command, next_depth: u32) {
    cmd.env(HOST_CALL_DEPTH_ENV, next_depth.to_string());
}

pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-layer seam executing a [`CompiledExecInvocation`] inside a leased VM session.
pub trait ExecSessionDriver: Send + Sync {
    fn run_exec<'a>(
        &'a self,
        lease: &'a VmSessionLease,
        invocation: &'a CompiledExecInvocation,
        timeout: Duration,
    ) -> DriverFuture<'a, Result<RawExecOutput, VmError>>;
}

/// Default production [`ExecSessionDriver`] communicating with `berth-guestd`
/// over [`GuestTransport`](crate::vm::transport::GuestTransport).
#[derive(Debug, Default)]
pub struct GuestTransportExecDriver;

impl ExecSessionDriver for GuestTransportExecDriver {
    fn run_exec<'a>(
        &'a self,
        lease: &'a VmSessionLease,
        invocation: &'a CompiledExecInvocation,
        timeout: Duration,
    ) -> DriverFuture<'a, Result<RawExecOutput, VmError>> {
        Box::pin(async move {
            let fut = async {
                // Subscribe to session-scoped control events BEFORE sending StartSession
                // so concurrent sessions sharing one VM never steal or drop each other's events.
                let mut control_sub = lease
                    .transport
                    .subscribe_session_control(&invocation.session_id)
                    .await?;

                let files_sync_msg = invocation.build_session_files_sync_message();

                // P1-17: If we must send a config-only partial `WorkflowAssetSync`
                // (`truncated: true`), probe guest capabilities first (when unknown)
                // and fail closed on legacy guests lacking `workflow-sync-truncated`
                // so we NEVER prune previously projected host skills/hooks!
                if files_sync_msg.is_some() {
                    if !lease.transport.capabilities_known() {
                        let probe_id = control_sub
                            .send_control(ControlMessage::Hello {
                                protocol_version: berth_protocol::PROTOCOL_VERSION,
                                vm_epoch: 0,
                                account_key: String::new(),
                                client_nonce: format!("exec-cap-{}", invocation.session_id),
                            })
                            .await?;
                        let mut probed = false;
                        while let Some(env) = control_sub.recv().await? {
                            match env.payload {
                                ControlMessage::HelloAck { .. } if env.id == probe_id => {
                                    probed = true;
                                    break;
                                }
                                ControlMessage::Error { code, message } if env.id == probe_id => {
                                    return Err(VmError::Exec(format!(
                                        "guest rejected capability probe ({code}: {message})"
                                    )));
                                }
                                _ => {}
                            }
                        }
                        if !probed {
                            return Err(VmError::Backend {
                                backend: "transport",
                                message: format!(
                                    "control stream reached EOF awaiting capability HelloAck for session '{}'",
                                    invocation.session_id
                                ),
                            });
                        }
                    }
                    if !lease.transport.supports_workflow_sync_truncated() {
                        return Err(VmError::Exec(format!(
                            "cannot safely send config-only partial WorkflowAssetSync for '{}' without end-to-end `workflow-sync-truncated` support (legacy VM image or legacy VM-host relay would prune previously projected guest assets); update VM image/host with `berth vm update`",
                            invocation.session_id
                        )));
                    }
                }

                let start_msg = invocation.build_start_session_message();
                control_sub.send_control(start_msg).await?;

                // P1-23 / P1-18: Require an explicitly observed matching `SessionStarted`
                // BEFORE opening `ChannelKind::Exec` and sending `StreamBind`; fail as a
                // transport error on control EOF rather than proceeding unready!
                let mut session_started = false;
                let mut early_exit_code: Option<i32> = None;
                let mut stderr_msg = String::new();
                while let Some(env) = control_sub.recv().await? {
                    match env.payload {
                        ControlMessage::SessionStarted { session_id, .. }
                            if session_id == invocation.session_id =>
                        {
                            session_started = true;
                            break;
                        }
                        ControlMessage::SessionExited {
                            session_id,
                            exit_code: code,
                            stderr,
                            ..
                        } if session_id == invocation.session_id => {
                            if let Some(err_text) = stderr
                                && !err_text.trim().is_empty()
                                && stderr_msg.is_empty()
                            {
                                stderr_msg = err_text;
                            }
                            early_exit_code = Some(code);
                            break;
                        }
                        ControlMessage::Error { code, message } => {
                            stderr_msg = format!("{code}: {message}");
                            early_exit_code = Some(1);
                            break;
                        }
                        _ => {}
                    }
                }
                if let Some(code) = early_exit_code {
                    return Ok(RawExecOutput {
                        stdout: String::new(),
                        stderr: stderr_msg,
                        exit_code: code,
                    });
                }
                if !session_started {
                    return Err(VmError::Backend {
                        backend: "transport",
                        message: format!(
                            "control stream reached EOF before SessionStarted for session '{}'",
                            invocation.session_id
                        ),
                    });
                }

                // R4 P1-14: Once `SessionStarted` has been observed, arm bounded
                // cancellation (`CancelSession`) so ANY post-start failure
                // (e.g. `E_WORKFLOW_ASSET`, workflow fence EOF, `open_channel(Exec)`
                // failure, or missing `SessionExited`) cleans up the started guest
                // session instead of stranding its trampoline on a shared transport!
                let mut session_exited = false;
                let post_start_res: Result<RawExecOutput, VmError> = async {
                    // P1-18: Send `WorkflowAssetSync` and await a correlated FIFO `Hello` ->
                    // `HelloAck` completion fence BEFORE opening `ChannelKind::Exec` so the
                    // guest cannot release the start gate before required configuration is
                    // applied or rejected!
                    if let Some(sync_msg) = files_sync_msg {
                        let wf_req_id = control_sub.send_control(sync_msg).await?;
                        let fence_id = control_sub
                            .send_control(ControlMessage::Hello {
                                protocol_version: berth_protocol::PROTOCOL_VERSION,
                                vm_epoch: 0,
                                account_key: String::new(),
                                client_nonce: format!("wf-fence-{}", invocation.session_id),
                            })
                            .await?;
                        let mut fenced = false;
                        while let Some(env) = control_sub.recv().await? {
                            match env.payload {
                                ControlMessage::HelloAck { .. } if env.id == fence_id => {
                                    fenced = true;
                                    break;
                                }
                                ControlMessage::Error { code, message }
                                    if env.id == wf_req_id || env.id == fence_id =>
                                {
                                    return Err(VmError::Exec(format!(
                                        "guest rejected WorkflowAssetSync ({code}: {message})"
                                    )));
                                }
                                ControlMessage::SessionExited {
                                    session_id,
                                    exit_code: code,
                                    stderr,
                                    ..
                                } if session_id == invocation.session_id => {
                                    session_exited = true;
                                    return Ok(RawExecOutput {
                                        stdout: String::new(),
                                        stderr: stderr.unwrap_or_default(),
                                        exit_code: code,
                                    });
                                }
                                _ => {}
                            }
                        }
                        if !fenced {
                            return Err(VmError::Backend {
                                backend: "transport",
                                message: format!(
                                    "control stream reached EOF awaiting WorkflowAssetSync completion fence for session '{}'",
                                    invocation.session_id
                                ),
                            });
                        }
                    }

                    let exec_stream = lease.transport.open_channel(ChannelKind::Exec).await?;
                    // Send explicit StreamBind JSON header matching `berth-guestd::handle_exec_stream`
                    // BEFORE streaming stdin payload!
                    let bind_bytes = serde_json::to_vec(&serde_json::json!({
                        "session_id": invocation.session_id,
                    }))
                    .map_err(|e| VmError::InvalidConfig(e.to_string()))?;
                    exec_stream.send_message(Bytes::from(bind_bytes)).await?;
                    let (exec_rd, exec_wr) = exec_stream.split();
                    let stdin_payload = invocation.plan.stdin_payload.clone();
                    let write_fut = async move {
                        if let Some(payload) = stdin_payload {
                            exec_wr
                                .send(Bytes::copy_from_slice(payload.as_bytes()))
                                .await?;
                        }
                        exec_wr.finish().await?;
                        Ok::<(), VmError>(())
                    };
                    let read_fut = async move {
                        let mut stdout_buf = Vec::new();
                        while let Some(chunk) = exec_rd.recv().await? {
                            stdout_buf.extend_from_slice(&chunk);
                        }
                        Ok::<Vec<u8>, VmError>(stdout_buf)
                    };
                    let ((), stdout_buf) = tokio::try_join!(write_fut, read_fut)?;

                    let mut exit_code: Option<i32> = None;
                    while let Some(env) = control_sub.recv().await? {
                        match env.payload {
                            ControlMessage::SessionStarted { .. } => {}
                            ControlMessage::SessionExited {
                                session_id,
                                exit_code: code,
                                stderr,
                                ..
                            } if session_id == invocation.session_id => {
                                if let Some(err_text) = stderr
                                    && !err_text.trim().is_empty()
                                    && stderr_msg.is_empty()
                                {
                                    stderr_msg = err_text;
                                }
                                exit_code = Some(code);
                                session_exited = true;
                                break;
                            }
                            ControlMessage::Error { code, message } => {
                                stderr_msg = format!("{code}: {message}");
                                exit_code = Some(1);
                                break;
                            }
                            _ => {}
                        }
                    }

                    // Treat control EOF without an explicit SessionExited (or Error)
                    // as a transport error — NEVER fabricate exit code 0!
                    let Some(exit_code) = exit_code else {
                        return Err(VmError::Backend {
                            backend: "transport",
                            message: format!(
                                "control stream reached EOF before receiving SessionExited for session '{}'",
                                invocation.session_id
                            ),
                        });
                    };

                    Ok(RawExecOutput {
                        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
                        stderr: stderr_msg,
                        exit_code,
                    })
                }
                .await;

                if !session_exited && !lease.transport.is_closed() {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        lease.transport.send_control(ControlMessage::CancelSession {
                            session_id: invocation.session_id.clone(),
                        }),
                    )
                    .await;
                }
                post_start_res
            };

            match tokio::time::timeout(timeout, fut).await {
                Ok(res) => res,
                Err(_) => {
                    let cancel_timeout =
                        timeout.clamp(Duration::from_millis(25), Duration::from_secs(1));
                    let _ = tokio::time::timeout(
                        cancel_timeout,
                        lease.transport.send_control(ControlMessage::CancelSession {
                            session_id: invocation.session_id.clone(),
                        }),
                    )
                    .await;
                    Err(VmError::Timeout(format!(
                        "exec session '{}' timed out after {:?}",
                        invocation.session_id, timeout
                    )))
                }
            }
        })
    }
}

/// Complete host-side parameters for one orchestrated `berth exec` call.
#[derive(Debug, Clone)]
pub struct OrchestratedExecParams {
    pub agent: String,
    pub vm_spec: AccountVmSpec,
    pub gateway_ctx: GatewayContext,
    pub gateway_loopback_port: u16,
    pub guest_cwd: String,
    pub request: ExecRequest,
    /// Optional explicit sub-second/custom timeout override (takes precedence over `request.timeout_secs`).
    pub timeout_override: Option<Duration>,
    /// Optional explicit host call depth override (reads `_BERTH_HOST_CALL_DEPTH` when `None`).
    pub host_call_depth_override: Option<u32>,
}

/// Reads and parses the host-side `_BERTH_HOST_CALL_DEPTH` environment variable.
pub fn read_host_call_depth_from_env() -> Result<u32, VmError> {
    match std::env::var(HOST_CALL_DEPTH_ENV) {
        Ok(raw) => parse_host_call_depth(&raw),
        Err(std::env::VarError::NotPresent) => Ok(0),
        Err(std::env::VarError::NotUnicode(_)) => Err(VmError::InvalidConfig(format!(
            "{HOST_CALL_DEPTH_ENV} contains non-UTF-8 data"
        ))),
    }
}

/// Parses a raw `_BERTH_HOST_CALL_DEPTH` string (empty defaults to `0`).
pub fn parse_host_call_depth(raw: &str) -> Result<u32, VmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed.parse::<u32>().map_err(|e| {
        VmError::InvalidConfig(format!(
            "invalid {HOST_CALL_DEPTH_ENV} value '{trimmed}': {e}"
        ))
    })
}

/// Enforces the host recursion limit (`<= 2` allowed; `>= 3` rejected fail-closed)
/// and returns the next child depth (`depth + 1`) for host-side child tracking.
pub fn validate_host_call_depth(current_depth: u32) -> Result<u32, VmError> {
    if current_depth > MAX_HOST_CALL_DEPTH {
        return Err(VmError::RecursionLimitExceeded {
            depth: current_depth,
            max: MAX_HOST_CALL_DEPTH,
        });
    }
    Ok(current_depth + 1)
}

/// RAII drop guard ensuring an acquired [`VmSessionLease`] is ALWAYS released
/// back to [`VmManager`] even if the enclosing `execute()` future is cancelled
/// externally mid-flight.
struct SessionLeaseGuard {
    vm_manager: Arc<VmManager>,
    account_key: String,
    session_id: String,
    transport: GuestTransport,
    released: bool,
}

impl SessionLeaseGuard {
    fn new(vm_manager: Arc<VmManager>, lease: &VmSessionLease) -> Self {
        Self {
            vm_manager,
            account_key: lease.account_key.clone(),
            session_id: lease.session_id.clone(),
            transport: lease.transport.clone(),
            released: false,
        }
    }

    async fn release(mut self) {
        self.released = true;
        self.vm_manager
            .release_session(&self.account_key, &self.session_id)
            .await;
    }
}

impl Drop for SessionLeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            // Release synchronously so session accounting updates immediately on drop,
            // preventing leaked active sessions from blocking idle auto-shutdown.
            self.vm_manager
                .release_session_sync(&self.account_key, &self.session_id);
            if !self.transport.is_closed()
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let transport = self.transport.clone();
                let session_id = self.session_id.clone();
                rt.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        transport.send_control(ControlMessage::CancelSession { session_id }),
                    )
                    .await;
                });
            }
        }
    }
}

/// Non-interactive `berth exec` orchestrator backed strictly by [`AgentRegistry`]
/// and [`VmManager`].
pub struct ExecOrchestrator {
    registry: Arc<AgentRegistry>,
    vm_manager: Arc<VmManager>,
    driver: Arc<dyn ExecSessionDriver>,
    account_semaphores: StdMutex<HashMap<String, Arc<Semaphore>>>,
}

impl ExecOrchestrator {
    pub fn new(registry: Arc<AgentRegistry>, vm_manager: Arc<VmManager>) -> Self {
        Self::with_driver(registry, vm_manager, Arc::new(GuestTransportExecDriver))
    }

    pub fn with_driver(
        registry: Arc<AgentRegistry>,
        vm_manager: Arc<VmManager>,
        driver: Arc<dyn ExecSessionDriver>,
    ) -> Self {
        Self {
            registry,
            vm_manager,
            driver,
            account_semaphores: StdMutex::new(HashMap::new()),
        }
    }

    fn account_semaphore(&self, account_key: &str) -> Arc<Semaphore> {
        let mut guard = self
            .account_semaphores
            .lock()
            .expect("exec account_semaphores lock poisoned");
        Arc::clone(
            guard
                .entry(account_key.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(1))),
        )
    }

    /// Executes a non-interactive agent turn through [`AgentRegistry`] + [`VmManager`].
    pub async fn execute(&self, params: OrchestratedExecParams) -> Result<ExecResult, VmError> {
        let current_depth = match params.host_call_depth_override {
            Some(d) => d,
            None => read_host_call_depth_from_env()?,
        };
        let next_depth = validate_host_call_depth(current_depth)?;
        let host_child_env = host_child_env_with_depth(next_depth);

        // Zero `match agent`: strictly resolve through AgentRegistry.
        let adapter = self
            .registry
            .resolve(&params.agent)
            .ok_or_else(|| VmError::UnknownAgent(params.agent.clone()))?;

        let total_timeout = params.timeout_override.unwrap_or_else(|| {
            if params.request.timeout_secs == 0 {
                DEFAULT_EXEC_TIMEOUT
            } else {
                Duration::from_secs(params.request.timeout_secs)
            }
        });
        let deadline = Instant::now() + total_timeout;

        // Per-account serialization queue bounded by the caller's timeout.
        // Cross-account calls use independent semaphores and run fully in parallel.
        let sem = self.account_semaphore(&params.vm_spec.account_key);
        let remaining_for_queue = deadline.saturating_duration_since(Instant::now());
        let _permit = tokio::time::timeout(remaining_for_queue, sem.acquire_owned())
            .await
            .map_err(|_| {
                VmError::Timeout(format!(
                    "timed out waiting for same-account exec queue for '{}' after {:?}",
                    params.vm_spec.account_key, total_timeout
                ))
            })?
            .map_err(|_| VmError::Exec("account execution semaphore closed".into()))?;

        let binding = adapter.gateway_binding(&params.gateway_ctx);
        binding.assert_clean_env().map_err(VmError::InvalidConfig)?;

        let prompt_injection = adapter.prompt_injection();
        let plan = adapter.build_exec_plan(&params.request);

        let mut guest_env = binding.set_env.clone();
        for (k, v) in &plan.extra_env {
            if is_forbidden_berth_env_key(k) || k.eq_ignore_ascii_case(HOST_CALL_DEPTH_ENV) {
                return Err(VmError::InvalidConfig(format!(
                    "adapter '{}' attempted to inject forbidden host env key '{k}' into VM",
                    adapter.spec().id
                )));
            }
            guest_env.insert(k.clone(), v.clone());
        }
        // Honor GatewayBinding::unset_env and defensively strip host recursion marker
        // so neither unset keys nor `_BERTH_HOST_CALL_DEPTH` ever enter the VM.
        for key in &binding.unset_env {
            guest_env.remove(key);
        }
        guest_env.remove(HOST_CALL_DEPTH_ENV);

        // Single source of truth for RegionalProfile: derive from GatewayContext
        // and reject any conflicting pre-set AccountVmSpec.regional_profile fail-closed.
        let derived_region = RegionalProfile {
            timezone: params.gateway_ctx.timezone.clone(),
            locale: params.gateway_ctx.locale.clone(),
            country_code: params.gateway_ctx.country_code.clone(),
        };
        let mut vm_spec = params.vm_spec;
        if let Some(ref existing) = vm_spec.regional_profile {
            if existing != &derived_region {
                return Err(VmError::InvalidConfig(format!(
                    "AccountVmSpec.regional_profile ({existing:?}) conflicts with GatewayContext regional profile ({derived_region:?})"
                )));
            }
        } else {
            vm_spec.regional_profile = Some(derived_region);
        }

        // Enforce timeout across VM acquisition as well!
        let remaining_for_acquire = deadline.saturating_duration_since(Instant::now());
        if remaining_for_acquire.is_zero() {
            return Err(VmError::Timeout(format!(
                "exec timeout budget exhausted before VM acquisition for '{}'",
                vm_spec.account_key
            )));
        }
        let lease = tokio::time::timeout(
            remaining_for_acquire,
            self.vm_manager
                .acquire_session(&vm_spec, format!("exec:{}", adapter.spec().id)),
        )
        .await
        .map_err(|_| {
            VmError::Timeout(format!(
                "timed out acquiring VM session for '{}' after {:?}",
                vm_spec.account_key, total_timeout
            ))
        })??;

        // RAII drop guard guarantees lease release even if this future is cancelled externally.
        let lease_guard = SessionLeaseGuard::new(Arc::clone(&self.vm_manager), &lease);

        let (ws_host_os, ws_host_arch, ws_shell) =
            crate::workstation::detect_workstation_host_metadata();
        let ws_mode = if plan.workstation_enabled {
            "standard"
        } else if plan.read_only_workspace {
            "read_only"
        } else {
            "off"
        };
        let timezone = (!params.gateway_ctx.timezone.trim().is_empty())
            .then(|| params.gateway_ctx.timezone.clone());
        let locale = (!params.gateway_ctx.locale.trim().is_empty())
            .then(|| params.gateway_ctx.locale.clone());

        // Capability-gated by `WorkspaceBoundExecDriver` AFTER `Hello` -> `HelloAck`
        // confirms `session-projection-v1`; keep `None` by default so legacy guest
        // images never receive an unsupported ephemeral phantom mount field.
        let ephemeral_session_mount_relpath = None;

        let invocation = CompiledExecInvocation {
            session_id: lease.session_id.clone(),
            agent_id: adapter.spec().id.to_string(),
            guest_cwd: if params.guest_cwd.trim().is_empty() {
                "/workspace".to_string()
            } else {
                params.guest_cwd
            },
            plan,
            unset_env: binding.unset_env.clone(),
            config_patches: binding.config_patches.clone(),
            subprocess_scrub_keys: binding.subprocess_scrub_keys.clone(),
            gateway_binding: binding,
            prompt_injection,
            guest_env,
            next_host_call_depth: next_depth,
            host_child_env,
            gateway_loopback_port: params.gateway_loopback_port,
            session_token: params.gateway_ctx.session_token.clone(),
            timezone,
            locale,
            strict_region: true,
            workstation_host_os: Some(ws_host_os),
            workstation_host_arch: Some(ws_host_arch),
            workstation_shell: Some(ws_shell),
            workstation_mode: Some(ws_mode.to_string()),
            ephemeral_session_mount_relpath,
        };

        let remaining_for_exec = deadline.saturating_duration_since(Instant::now());
        let exec_res = if remaining_for_exec.is_zero() {
            Err(VmError::Timeout(format!(
                "exec timeout budget exhausted before guest launch for '{}'",
                vm_spec.account_key
            )))
        } else {
            self.driver
                .run_exec(&lease, &invocation, remaining_for_exec)
                .await
        };

        // Explicit release on normal completion (drop guard handles cancellation/panics).
        lease_guard.release().await;

        let raw = exec_res?;
        let expects_json =
            params.request.json_output || raw_args_request_json_output(&params.request.raw_args);
        Ok(adapter.parse_exec_output_for_mode(
            &raw.stdout,
            &raw.stderr,
            raw.exit_code,
            expects_json,
        ))
    }
}

fn raw_args_request_json_output(raw_args: &[String]) -> bool {
    let mut iter = raw_args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--json" {
            return true;
        }
        if let Some(val) = arg.strip_prefix("--output-format=")
            && val.to_ascii_lowercase().contains("json")
        {
            return true;
        }
        if arg == "--output-format"
            && let Some(next) = iter.next()
            && next.to_ascii_lowercase().contains("json")
        {
            return true;
        }
    }
    false
}
