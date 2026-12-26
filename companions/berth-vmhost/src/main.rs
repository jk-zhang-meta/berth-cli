//! `berth-vmhost` CLI entrypoint: `--probe-hcs`, `--selftest-pipe`, `--selftest-vhdx`, and `--serve`.

use std::io;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use berth_vmhost::hcs_ffi;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SelftestMode {
    Ping,
    Echo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    ProbeHcs,
    SelftestPipe {
        pipe: Option<String>,
        auth_key_file: Option<PathBuf>,
        mode: SelftestMode,
        expect_bytes: Option<u64>,
        timeout_secs: u64,
    },
    SelftestVhdx {
        path: PathBuf,
        size_mb: u64,
    },
    CreateVhdx {
        path: PathBuf,
        size_mb: u64,
        owner_sid: Option<String>,
    },
    ApplyDiskAcl {
        path: PathBuf,
        read_only: bool,
        owner_sid: Option<String>,
    },
    Serve {
        pipe: Option<String>,
        owner_sid: Option<String>,
        auth_key_file: Option<PathBuf>,
    },
    Help,
}

fn parse_args<I, S>(args: I) -> Result<Command>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let list: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if list.is_empty() {
        return Ok(Command::Help);
    }

    let mut i = 0usize;
    let mut cmd_kind: Option<&'static str> = None;
    let mut pipe: Option<String> = None;
    let mut owner_sid: Option<String> = None;
    let mut auth_key_file: Option<PathBuf> = None;
    let mut mode = SelftestMode::Ping;
    let mut expect_bytes: Option<u64> = None;
    let mut timeout_secs: u64 = 30;
    let mut vhdx_path: Option<PathBuf> = None;
    let mut size_mb: Option<u64> = None;
    let mut read_only = false;

    while i < list.len() {
        match list[i].as_str() {
            "--help" | "-h" => return Ok(Command::Help),
            "--probe-hcs" => cmd_kind = Some("probe"),
            "--selftest-pipe" => cmd_kind = Some("selftest"),
            "--selftest-vhdx" => cmd_kind = Some("selftest_vhdx"),
            "--create-vhdx" => cmd_kind = Some("create_vhdx"),
            "--apply-disk-acl" => cmd_kind = Some("apply_disk_acl"),
            "--read-only" => read_only = true,
            "--serve" => cmd_kind = Some("serve"),
            "--pipe" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--pipe requires a value"))?;
                pipe = Some(v.clone());
            }
            "--path" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--path requires a VHDX file path"))?;
                vhdx_path = Some(PathBuf::from(v));
            }
            "--size-mb" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--size-mb requires an integer size in MiB"))?;
                size_mb = Some(v.parse::<u64>().context("invalid --size-mb integer")?);
            }
            "--owner-sid" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--owner-sid requires a value"))?;
                owner_sid = Some(v.clone());
            }
            "--auth-key-file" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--auth-key-file requires a value"))?;
                auth_key_file = Some(PathBuf::from(v));
            }
            "--mode" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--mode requires 'ping' or 'echo'"))?;
                mode = match v.as_str() {
                    "ping" => SelftestMode::Ping,
                    "echo" => SelftestMode::Echo,
                    other => bail!("invalid --mode '{other}' (expected 'ping' or 'echo')"),
                };
            }
            "--expect-bytes" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--expect-bytes requires a byte count"))?;
                expect_bytes = Some(v.parse::<u64>().context("invalid --expect-bytes integer")?);
            }
            "--timeout-secs" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--timeout-secs requires seconds"))?;
                timeout_secs = v.parse::<u64>().context("invalid --timeout-secs integer")?;
            }
            other => bail!("unknown argument '{other}' (try --help)"),
        }
        i += 1;
    }

    match cmd_kind {
        Some("probe") => Ok(Command::ProbeHcs),
        Some("selftest") => Ok(Command::SelftestPipe {
            pipe,
            auth_key_file,
            mode,
            expect_bytes,
            timeout_secs,
        }),
        Some("selftest_vhdx") => {
            let path = vhdx_path.ok_or_else(|| {
                anyhow::anyhow!("--selftest-vhdx requires --path <C:\\...\\test.vhdx>")
            })?;
            Ok(Command::SelftestVhdx {
                path,
                size_mb: size_mb.unwrap_or(16),
            })
        }
        Some("create_vhdx") => {
            let path = vhdx_path.ok_or_else(|| {
                anyhow::anyhow!("--create-vhdx requires --path <C:\\...\\home.vhdx>")
            })?;
            Ok(Command::CreateVhdx {
                path,
                size_mb: size_mb.unwrap_or(4096),
                owner_sid,
            })
        }
        Some("apply_disk_acl") => {
            let path = vhdx_path.ok_or_else(|| {
                anyhow::anyhow!("--apply-disk-acl requires --path <C:\\...\\disk.vhdx>")
            })?;
            Ok(Command::ApplyDiskAcl {
                path,
                read_only,
                owner_sid,
            })
        }
        Some("serve") => Ok(Command::Serve {
            pipe,
            owner_sid,
            auth_key_file,
        }),
        _ => bail!(
            "must specify one of --probe-hcs, --selftest-pipe, --selftest-vhdx, --create-vhdx, --apply-disk-acl, or --serve (try --help)"
        ),
    }
}

fn print_usage() {
    println!(
        "berth-vmhost {}\n\
         Windows HCS micro-VM host service & Phase 0.1 probe\n\n\
         USAGE:\n\
           berth-vmhost --probe-hcs\n\
           berth-vmhost --selftest-pipe [--pipe <\\\\.\\pipe\\...>] [--auth-key-file <path>] [--mode ping|echo] [--expect-bytes <N>] [--timeout-secs <N>]\n\
           berth-vmhost --selftest-vhdx --path <C:\\...\\test.vhdx> [--size-mb <N>]\n\
           berth-vmhost --create-vhdx --path <C:\\...\\home.vhdx> [--size-mb <N>] [--owner-sid <SID>]\n\
           berth-vmhost --apply-disk-acl --path <C:\\...\\disk.vhdx> [--read-only] [--owner-sid <SID>]\n\
           berth-vmhost --serve [--pipe <\\\\.\\pipe\\Berth\\<SID>>] [--owner-sid <SID>] [--auth-key-file <path>]",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(windows)]
mod server_win {
    use super::SelftestMode;
    use berth_vmhost::hcs_ffi::{ComputeCoreApi, LinuxKernelDirectVmSpec, probe_hcs};
    use berth_vmhost::hvsocket::{HvSocketStream, parse_guid};
    use berth_vmhost::pipe_acl::{
        OverlappedPipe, PipeIoAdapter, current_process_user_sid, default_pipe_path_for_sid,
        encode_hex, generate_random_32, validate_sid_string, write_protected_auth_key_file,
    };
    use berth_vmhost::vhdx::{
        apply_disk_acl, create_sparse_vhdx, inspect_vhdx_file, validate_disk_path_acl,
        validate_vhdx_path,
    };
    use berth_vmhost::{
        ControlRequest, ControlResponse, LiveVmCheck, ManagedVmMetadata, ReconcileDecision,
        VmRegistry, is_hcs_terminal_state, is_vm_absent_or_stopped_in_enum, read_control_frame,
        reconcile_existing_vm, relay_bidirectional, write_control_frame,
    };

    use anyhow::{Context, Result, bail};
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use tracing::{error, info, warn};

    struct CleanupFileGuard(Option<PathBuf>);

    impl Drop for CleanupFileGuard {
        fn drop(&mut self) {
            if let Some(path) = self.0.take() {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    pub fn run_selftest_vhdx(path: PathBuf, size_mb: u64) -> Result<()> {
        let path_str = path.to_string_lossy().into_owned();
        validate_vhdx_path(&path_str)
            .with_context(|| format!("validate selftest VHDX path '{path_str}'"))?;
        if path.exists() {
            bail!(
                "refusing to overwrite existing VHDX file '{}'",
                path.display()
            );
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent directory {}", parent.display()))?;
        }

        create_sparse_vhdx(&path, size_mb).with_context(|| {
            format!("create sparse VHDX via VirtDisk.dll at {}", path.display())
        })?;
        let mut cleanup = CleanupFileGuard(Some(path.clone()));

        let info = inspect_vhdx_file(&path)
            .with_context(|| format!("inspect real Windows VHDX at {}", path.display()))?;
        if info.vhdx_version != 1 {
            bail!("unexpected VHDX version {} (expected 1)", info.vhdx_version);
        }

        std::fs::remove_file(&path)
            .with_context(|| format!("remove temporary selftest VHDX {}", path.display()))?;
        cleanup.0 = None;
        let cleaned_up = !path.exists();

        let summary = serde_json::json!({
            "selftest_ok": true,
            "path": path_str,
            "size_mb": size_mb,
            "file_size_bytes": info.file_size_bytes,
            "active_header_index": info.active_header_index,
            "active_header_sequence": info.active_header_sequence,
            "vhdx_version": info.vhdx_version,
            "active_header_checksum": format!("0x{:08x}", info.active_header_checksum),
            "region_table_index": info.region_table_index,
            "region_entry_count": info.region_entry_count,
            "region_table_checksum": format!("0x{:08x}", info.region_table_checksum),
            "crc32c_valid": true,
            "cleaned_up": cleaned_up,
        });
        println!("{summary}");
        std::io::stdout().flush()?;
        Ok(())
    }

    pub fn run_create_vhdx(
        path: PathBuf,
        size_mb: u64,
        owner_sid_override: Option<String>,
    ) -> Result<()> {
        let path_str = path.to_string_lossy().into_owned();
        validate_vhdx_path(&path_str)
            .with_context(|| format!("validate VHDX path '{path_str}'"))?;
        let owner_sid = match owner_sid_override {
            Some(sid) => {
                validate_sid_string(&sid)?;
                sid
            }
            None => current_process_user_sid().context("resolve current process user SID")?,
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent directory {}", parent.display()))?;
        }

        let created = if !path.exists() {
            create_sparse_vhdx(&path, size_mb).with_context(|| {
                format!("create sparse VHDX via VirtDisk.dll at {}", path.display())
            })?;
            true
        } else {
            false
        };

        let info = inspect_vhdx_file(&path)
            .with_context(|| format!("inspect VHDX at {}", path.display()))?;
        let sddl = apply_disk_acl(&path, &owner_sid, false)
            .with_context(|| format!("apply strict disk ACL to {}", path.display()))?;
        let audit = validate_disk_path_acl(&path, &owner_sid)
            .with_context(|| format!("audit disk ACL on {}", path.display()))?;
        if !audit.compliant {
            bail!(
                "applied disk ACL failed compliance audit on '{}': {:?}",
                path.display(),
                audit.violations
            );
        }

        let summary = serde_json::json!({
            "ok": true,
            "created": created,
            "path": path_str,
            "size_mb": size_mb,
            "file_size_bytes": info.file_size_bytes,
            "owner_sid": owner_sid,
            "sddl": sddl,
            "acl_compliant": audit.compliant,
        });
        println!("{summary}");
        std::io::stdout().flush()?;
        Ok(())
    }

    pub fn run_apply_disk_acl(
        path: PathBuf,
        read_only: bool,
        owner_sid_override: Option<String>,
    ) -> Result<()> {
        let path_str = path.to_string_lossy().into_owned();
        validate_vhdx_path(&path_str)
            .with_context(|| format!("validate VHDX path '{path_str}'"))?;
        if !path.is_file() {
            bail!("VHDX file does not exist: {}", path.display());
        }
        let owner_sid = match owner_sid_override {
            Some(sid) => {
                validate_sid_string(&sid)?;
                sid
            }
            None => current_process_user_sid().context("resolve current process user SID")?,
        };

        let sddl = apply_disk_acl(&path, &owner_sid, read_only)
            .with_context(|| format!("apply strict disk ACL to {}", path.display()))?;
        let audit = validate_disk_path_acl(&path, &owner_sid)
            .with_context(|| format!("audit disk ACL on {}", path.display()))?;
        if !audit.compliant {
            bail!(
                "applied disk ACL failed compliance audit on '{}': {:?}",
                path.display(),
                audit.violations
            );
        }

        let summary = serde_json::json!({
            "ok": true,
            "path": path_str,
            "read_only": read_only,
            "owner_sid": owner_sid,
            "sddl": sddl,
            "acl_compliant": audit.compliant,
        });
        println!("{summary}");
        std::io::stdout().flush()?;
        Ok(())
    }

    pub fn run_selftest_pipe(
        pipe_override: Option<String>,
        auth_key_file: Option<PathBuf>,
        mode: SelftestMode,
        expect_bytes: Option<u64>,
        timeout_secs: u64,
    ) -> Result<()> {
        let owner_sid = current_process_user_sid().context("resolve current process user SID")?;
        let pipe_path = pipe_override
            .unwrap_or_else(|| format!(r"\\.\pipe\Berth-Selftest-{}", std::process::id()));

        let auth_key = if let Some(ref key_path) = auth_key_file {
            let key = generate_random_32();
            write_protected_auth_key_file(key_path, &owner_sid, &key)
                .with_context(|| format!("write protected auth key file {}", key_path.display()))?;
            Some(key)
        } else {
            None
        };

        let (pipe, sddl) = OverlappedPipe::create_server_instance(&pipe_path, &owner_sid, true, 1)
            .with_context(|| format!("create hardened Named Pipe '{pipe_path}'"))?;

        let ready = serde_json::json!({
            "ready": true,
            "pipe": pipe_path,
            "owner_sid": owner_sid,
            "sddl": sddl,
            "reject_remote_clients": true,
            "auth_key_file": auth_key_file.as_ref().map(|p| p.display().to_string()),
            "mode": match mode { SelftestMode::Ping => "ping", SelftestMode::Echo => "echo" },
            "pid": std::process::id(),
        });
        println!("{ready}");
        std::io::stdout().flush()?;

        let timeout_ms = timeout_secs.saturating_mul(1000).min(u32::MAX as u64) as u32;
        pipe.wait_for_client(Some(timeout_ms))
            .context("wait for selftest Named Pipe client")?;

        let caller_sid = pipe
            .verify_client_sid(&[owner_sid.as_str()])
            .context("verify client SID via ImpersonateNamedPipeClient")?;

        let auth_verified = if let Some(ref key) = auth_key {
            pipe.server_handshake(key)
                .context("mutual HMAC-SHA256 server-identity handshake")?;
            true
        } else {
            false
        };

        match mode {
            SelftestMode::Ping => {
                let mut reader = PipeIoAdapter(&pipe);
                let req = read_control_frame::<_, ControlRequest>(&mut reader)
                    .context("read length-prefixed JSON control request")?
                    .ok_or_else(|| anyhow::anyhow!("client disconnected before sending ping"))?;
                let nonce = match req {
                    ControlRequest::Ping { nonce } => nonce,
                    other => bail!("unexpected control request {other:?} in ping selftest"),
                };
                let resp = ControlResponse::Pong {
                    nonce: nonce.clone(),
                    owner_sid: owner_sid.clone(),
                    caller_sid: caller_sid.clone(),
                    pipe: pipe_path.clone(),
                    auth_verified,
                };
                let mut writer = PipeIoAdapter(&pipe);
                write_control_frame(&mut writer, &resp)
                    .context("write length-prefixed JSON pong response")?;
                // Wait boundedly for the client to finish reading and close without
                // ever calling blocking FlushFileBuffers.
                pipe.wait_for_peer_close(timeout_ms.min(5_000));
                pipe.disconnect();

                let summary = serde_json::json!({
                    "selftest_ok": true,
                    "mode": "ping",
                    "pipe": pipe_path,
                    "caller_sid": caller_sid,
                    "auth_verified": auth_verified,
                    "nonce": nonce,
                });
                println!("{summary}");
                std::io::stdout().flush()?;
            }
            SelftestMode::Echo => {
                let mut buf = vec![0u8; 65536];
                let mut hasher = Sha256::new();
                let mut total: u64 = 0;

                loop {
                    if let Some(target) = expect_bytes
                        && total >= target
                    {
                        break;
                    }
                    let max_read = match expect_bytes {
                        Some(target) => ((target - total) as usize).min(buf.len()),
                        None => buf.len(),
                    };
                    let n = pipe.read_chunk(&mut buf[..max_read])?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    pipe.write_all(&buf[..n])?;
                    total += n as u64;
                }
                if expect_bytes.is_some() {
                    pipe.wait_for_peer_close(timeout_ms.min(500));
                }
                pipe.disconnect();

                let sha = encode_hex(&hasher.finalize());
                let summary = serde_json::json!({
                    "selftest_ok": true,
                    "mode": "echo",
                    "pipe": pipe_path,
                    "caller_sid": caller_sid,
                    "auth_verified": auth_verified,
                    "bytes_echoed": total,
                    "sha256": sha,
                });
                println!("{summary}");
                std::io::stdout().flush()?;
            }
        }
        Ok(())
    }

    pub fn run_serve(
        pipe_override: Option<String>,
        owner_sid_override: Option<String>,
        auth_key_file: Option<PathBuf>,
    ) -> Result<()> {
        let owner_sid = match owner_sid_override {
            Some(sid) => {
                validate_sid_string(&sid)?;
                sid
            }
            None => current_process_user_sid().context("resolve current process user SID")?,
        };
        let pipe_path = match pipe_override {
            Some(p) => p,
            None => default_pipe_path_for_sid(&owner_sid)?,
        };

        let auth_key = if let Some(ref key_path) = auth_key_file {
            let key = generate_random_32();
            write_protected_auth_key_file(key_path, &owner_sid, &key)
                .with_context(|| format!("write protected auth key file {}", key_path.display()))?;
            Some(key)
        } else {
            None
        };

        let hcs_api = ComputeCoreApi::load().ok();
        let registry = Arc::new(Mutex::new(VmRegistry::default()));
        let vm_locks: VmLifecycleLocks = Arc::new(Mutex::new(std::collections::BTreeMap::new()));

        let mut first = true;
        loop {
            let (pipe, sddl) =
                OverlappedPipe::create_server_instance(&pipe_path, &owner_sid, first, 255)
                    .with_context(|| format!("create Named Pipe instance '{pipe_path}'"))?;
            if first {
                info!(pipe = %pipe_path, owner_sid = %owner_sid, sddl = %sddl, "berth-vmhost listening");
                first = false;
            }
            if let Err(err) = pipe.wait_for_client(None) {
                error!(error = %err, "ConnectNamedPipe failed");
                continue;
            }

            let pipe = Arc::new(pipe);
            let owner_clone = owner_sid.clone();
            let pipe_path_clone = pipe_path.clone();
            let reg_clone = Arc::clone(&registry);
            let api_clone = hcs_api.clone();
            let locks_clone = Arc::clone(&vm_locks);

            std::thread::spawn(move || {
                if let Err(err) = handle_client(
                    pipe,
                    &owner_clone,
                    &pipe_path_clone,
                    auth_key.as_ref(),
                    reg_clone,
                    api_clone,
                    locks_clone,
                ) {
                    warn!(error = %err, "client session ended with error");
                }
            });
        }
    }

    type VmLifecycleLocks = Arc<Mutex<std::collections::BTreeMap<String, Arc<Mutex<()>>>>>;

    fn vm_lifecycle_lock(locks: &VmLifecycleLocks, vm_id: &str) -> Arc<Mutex<()>> {
        let key = vm_id.to_ascii_lowercase();
        let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    fn handle_client(
        pipe: Arc<OverlappedPipe>,
        owner_sid: &str,
        pipe_path: &str,
        auth_key: Option<&[u8; 32]>,
        registry: Arc<Mutex<VmRegistry>>,
        hcs_api: Option<Arc<ComputeCoreApi>>,
        vm_locks: VmLifecycleLocks,
    ) -> Result<()> {
        let caller_sid = pipe.verify_client_sid(&[owner_sid])?;
        if let Some(key) = auth_key {
            pipe.server_handshake(key)?;
        }

        loop {
            let mut reader = PipeIoAdapter(&pipe);
            let Some(req) = read_control_frame::<_, ControlRequest>(&mut reader)? else {
                break;
            };

            match req {
                ControlRequest::Probe => {
                    let resp = ControlResponse::Probe {
                        report: probe_hcs(),
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::Ping { nonce } => {
                    let resp = ControlResponse::Pong {
                        nonce,
                        owner_sid: owner_sid.to_string(),
                        caller_sid: caller_sid.clone(),
                        pipe: pipe_path.to_string(),
                        auth_verified: auth_key.is_some(),
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::EnsureVm { vm_id, spec } => {
                    let vm_lock = vm_lifecycle_lock(&vm_locks, &vm_id);
                    let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let resp =
                        handle_ensure_vm(&vm_id, &spec, owner_sid, &registry, hcs_api.as_ref());
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::ShutdownVm { vm_id, force } => {
                    let vm_lock = vm_lifecycle_lock(&vm_locks, &vm_id);
                    let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let resp = handle_shutdown_vm(&vm_id, force, &registry, hcs_api.as_ref());
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::ListVms => {
                    let managed = registry
                        .lock()
                        .map_err(|_| anyhow::anyhow!("registry mutex poisoned"))?
                        .list_metadata();
                    let hcs_systems = match hcs_api.as_ref() {
                        Some(api) => api
                            .enumerate_compute_systems(None, 5_000)
                            .unwrap_or_default(),
                        None => Vec::new(),
                    };
                    let resp = ControlResponse::VmList {
                        managed,
                        hcs_systems,
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::OpenHvSocket { vm_id, port } => {
                    let target = {
                        let reg = registry
                            .lock()
                            .map_err(|_| anyhow::anyhow!("registry mutex poisoned"))?;
                        reg.lookup_hvsocket_target(&vm_id, port)
                    };
                    let (runtime_id, service_guid) = match target {
                        Ok(t) => t,
                        Err(err) => {
                            let mut writer = PipeIoAdapter(&pipe);
                            write_control_frame(
                                &mut writer,
                                &ControlResponse::Error {
                                    message: err.to_string(),
                                },
                            )?;
                            continue;
                        }
                    };

                    let hv_stream = match HvSocketStream::connect_vsock_port(runtime_id, port) {
                        Ok(s) => Arc::new(s),
                        Err(err) => {
                            let mut writer = PipeIoAdapter(&pipe);
                            write_control_frame(
                                &mut writer,
                                &ControlResponse::Error {
                                    message: format!(
                                        "AF_HYPERV connect({runtime_id}, port={port}) failed: {err}"
                                    ),
                                },
                            )?;
                            continue;
                        }
                    };

                    {
                        let mut writer = PipeIoAdapter(&pipe);
                        write_control_frame(
                            &mut writer,
                            &ControlResponse::StreamReady {
                                vm_id,
                                runtime_id: runtime_id.to_string(),
                                port,
                                service_guid,
                            },
                        )?;
                    }

                    relay_pipe_and_hvsocket(pipe, hv_stream);
                    break;
                }
            }
        }
        Ok(())
    }

    fn handle_ensure_vm(
        vm_id: &str,
        spec: &LinuxKernelDirectVmSpec,
        owner_sid: &str,
        registry: &Arc<Mutex<VmRegistry>>,
        hcs_api: Option<&Arc<ComputeCoreApi>>,
    ) -> ControlResponse {
        let Some(api) = hcs_api else {
            return ControlResponse::Error {
                message: "ComputeCore.dll is unavailable on this host".to_string(),
            };
        };

        let mut effective_spec = spec.clone();
        if !owner_sid.is_empty() && !effective_spec.hv_socket_sddl.contains(owner_sid) {
            effective_spec.hv_socket_sddl = format!(
                "{}(A;;FA;;;{owner_sid})",
                effective_spec.hv_socket_sddl.trim()
            );
        }

        let desired_digest = match effective_spec.normalized_spec_digest() {
            Ok(d) => d,
            Err(err) => {
                return ControlResponse::Error {
                    message: err.to_string(),
                };
            }
        };
        let config_json = match effective_spec.to_hcs_json() {
            Ok(j) => j,
            Err(err) => {
                return ControlResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        // Reconcile against live HCS state + normalized spec digest rather than
        // returning stale cached metadata blindly.
        let existing = registry.lock().ok().and_then(|reg| reg.get_entry(vm_id));

        if let Some((existing_meta, existing_handle)) = existing {
            let live = match existing_handle.get_properties(10_000) {
                Ok(props) => LiveVmCheck::Properties(props),
                Err(err) => LiveVmCheck::Unavailable(err.to_string()),
            };
            match reconcile_existing_vm(&existing_meta, &desired_digest, live) {
                ReconcileDecision::ReuseRunning {
                    runtime_id,
                    state,
                    allowed_ports,
                } => {
                    if let Ok(mut reg) = registry.lock() {
                        reg.update_live_state(vm_id, &runtime_id, state.clone());
                    }
                    return ControlResponse::VmReady {
                        vm_id: vm_id.to_string(),
                        runtime_id,
                        state,
                        allowed_ports,
                    };
                }
                ReconcileDecision::SpecMismatch { message } => {
                    return ControlResponse::Error { message };
                }
                ReconcileDecision::Recreate {
                    reason,
                    terminate_existing,
                } => {
                    warn!(
                        vm_id = %vm_id,
                        reason = %reason,
                        "existing VM failed live reconciliation; evicting before clean recreate"
                    );
                    if let Ok(mut reg) = registry.lock() {
                        let _ = reg.remove_if_runtime_matches(vm_id, &existing_meta.runtime_id);
                    }
                    if terminate_existing {
                        let _ = existing_handle.terminate(10_000);
                    }
                    drop(existing_handle);
                }
            }
        } else if let Ok(orphan) = api.open_compute_system(vm_id) {
            // An HCS compute system with this ID already exists outside our in-memory
            // registry (e.g., across a daemon restart). Never blindly assume its spec matches.
            match orphan.get_properties(10_000) {
                Ok(props) if props.state.eq_ignore_ascii_case("Running") => {
                    return ControlResponse::Error {
                        message: format!(
                            "VM '{vm_id}' already exists in HCS in state '{}' (runtime_id={}) with untracked spec; shut it down before recreating",
                            props.state,
                            props.runtime_id.as_deref().unwrap_or("<unknown>")
                        ),
                    };
                }
                Ok(props) => {
                    warn!(
                        vm_id = %vm_id,
                        state = %props.state,
                        "cleaning up stopped/crashed untracked HCS VM before recreate"
                    );
                    let _ = orphan.terminate(10_000);
                    drop(orphan);
                }
                Err(err) => {
                    warn!(
                        vm_id = %vm_id,
                        error = %err,
                        "terminating unreadable untracked HCS VM before recreate"
                    );
                    let _ = orphan.terminate(10_000);
                    drop(orphan);
                }
            }
        }

        for disk in &spec.scsi_attachments {
            let p = Path::new(&disk.path);
            if let Err(err) = inspect_vhdx_file(p) {
                return ControlResponse::Error {
                    message: format!("VHDX validation failed for '{}': {err}", disk.path),
                };
            }
            match validate_disk_path_acl(p, owner_sid) {
                Ok(audit) if audit.compliant => {}
                Ok(audit) => {
                    return ControlResponse::Error {
                        message: format!(
                            "disk ACL non-compliant for '{}': {:?}",
                            disk.path, audit.violations
                        ),
                    };
                }
                Err(err) => {
                    return ControlResponse::Error {
                        message: format!("disk ACL check failed for '{}': {err}", disk.path),
                    };
                }
            }
        }

        let system = match api.create_compute_system(vm_id, &config_json, 30_000) {
            Ok(sys) => Arc::new(sys),
            Err(err) => {
                return ControlResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        if let Err(err) = system.start(30_000) {
            let _ = system.terminate(5_000);
            return ControlResponse::Error {
                message: err.to_string(),
            };
        }

        let props = match system.get_properties(10_000) {
            Ok(p) => p,
            Err(err) => {
                let _ = system.terminate(5_000);
                return ControlResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        if !props.state.eq_ignore_ascii_case("Running") {
            let _ = system.terminate(5_000);
            return ControlResponse::Error {
                message: format!(
                    "VM '{vm_id}' failed to reach Running state after start (live state='{}')",
                    props.state
                ),
            };
        }

        let Some(runtime_id_str) = props.runtime_id.as_deref() else {
            let _ = system.terminate(5_000);
            return ControlResponse::Error {
                message: "HcsGetComputeSystemProperties did not return RuntimeId".to_string(),
            };
        };
        let runtime_id = match parse_guid(runtime_id_str) {
            Ok(g) => g,
            Err(err) => {
                let _ = system.terminate(5_000);
                return ControlResponse::Error {
                    message: format!("invalid HCS RuntimeId '{runtime_id_str}': {err}"),
                };
            }
        };

        let allowed_ports: std::collections::BTreeSet<u32> =
            spec.vsock_ports.iter().copied().collect();
        let meta = ManagedVmMetadata {
            vm_id: vm_id.to_string(),
            runtime_id: runtime_id.to_string(),
            state: props.state.clone(),
            allowed_ports: allowed_ports.clone(),
            spec_digest: desired_digest,
        };

        if let Ok(mut reg) = registry.lock() {
            reg.insert_running(meta, system);
        }

        ControlResponse::VmReady {
            vm_id: vm_id.to_string(),
            runtime_id: runtime_id.to_string(),
            state: props.state,
            allowed_ports: allowed_ports.into_iter().collect(),
        }
    }

    fn is_vm_explicitly_terminated(
        vm_id: &str,
        sys: &berth_vmhost::hcs_ffi::HcsComputeSystem,
        hcs_api: Option<&Arc<ComputeCoreApi>>,
    ) -> bool {
        // Explicit Microsoft Windows SDK (`winerror.h`) terminal/not-found/invalid-state HRESULTs:
        // - 0x80370107: HCS_E_TERMINATED
        // - 0x8037010E: HCS_E_SYSTEM_NOT_FOUND
        // - 0x80070490: HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
        // - 0x80370110: HCS_E_INVALID_STATE (returned on an open HCS_SYSTEM handle after a
        //               StopOnReset LinuxKernelDirect VM self-exits; MUST be cross-checked
        //               against strict `HcsEnumerateComputeSystems` so Paused/Created never
        //               false-positive).
        const HCS_E_TERMINATED: u32 = 0x8037_0107;
        const HCS_E_SYSTEM_NOT_FOUND: u32 = 0x8037_010E;
        const ERROR_NOT_FOUND_HR: u32 = 0x8007_0490;
        const HCS_E_INVALID_STATE: u32 = 0x8037_0110;

        match sys.get_properties(3_000) {
            Ok(props) => is_hcs_terminal_state(&props.state),
            Err(berth_vmhost::hcs_ffi::HcsError::HcsCallFailed {
                hr: HCS_E_TERMINATED | HCS_E_SYSTEM_NOT_FOUND | ERROR_NOT_FOUND_HR,
                ..
            }) => true,
            Err(berth_vmhost::hcs_ffi::HcsError::HcsCallFailed {
                hr: HCS_E_INVALID_STATE,
                ..
            }) => {
                if let Some(api) = hcs_api
                    && let Ok(systems) = api.enumerate_compute_systems_strict(3_000)
                {
                    return is_vm_absent_or_stopped_in_enum(vm_id, &systems);
                }
                false
            }
            Err(_) => false,
        }
    }

    fn confirm_vm_stopped_and_remove(
        vm_id: &str,
        runtime_id: &str,
        sys: Arc<berth_vmhost::hcs_ffi::HcsComputeSystem>,
        registry: &Arc<Mutex<VmRegistry>>,
    ) -> ControlResponse {
        let removed = registry
            .lock()
            .ok()
            .and_then(|mut reg| reg.remove_if_runtime_matches(vm_id, runtime_id));
        let was_removed = removed.is_some();
        // Drop both handles synchronously BEFORE writing `VmStopped` so
        // `HcsCloseComputeSystem` releases VHDX handles before the caller cleans up.
        drop(removed);
        drop(sys);
        if was_removed {
            ControlResponse::VmStopped {
                vm_id: vm_id.to_string(),
            }
        } else {
            ControlResponse::Error {
                message: format!(
                    "VM '{vm_id}' runtime changed concurrently during shutdown; refusing to confirm VmStopped"
                ),
            }
        }
    }

    fn handle_shutdown_vm(
        vm_id: &str,
        force: bool,
        registry: &Arc<Mutex<VmRegistry>>,
        hcs_api: Option<&Arc<ComputeCoreApi>>,
    ) -> ControlResponse {
        // Clone the handle without removing it from `VmRegistry` until
        // termination is explicitly confirmed, so a failed shutdown leaves
        // the handle available for forced escalation / retry.
        let entry = registry.lock().ok().and_then(|reg| reg.get_entry(vm_id));
        let Some((meta, sys)) = entry else {
            return ControlResponse::Error {
                message: format!("VM '{vm_id}' is not managed by this daemon"),
            };
        };
        if !force {
            // Give `berth-guestd`'s `LINUX_REBOOT_CMD_POWER_OFF` a short window
            // to transition the HCS VM cleanly to an explicit terminal state
            // before falling back to `HcsShutDownComputeSystem` / `HcsTerminateComputeSystem`.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                if is_vm_explicitly_terminated(vm_id, &sys, hcs_api) {
                    return confirm_vm_stopped_and_remove(vm_id, &meta.runtime_id, sys, registry);
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        let res = if force {
            sys.terminate(15_000)
        } else {
            sys.shutdown(5_000).or_else(|_| sys.terminate(15_000))
        };
        match res {
            Ok(()) => confirm_vm_stopped_and_remove(vm_id, &meta.runtime_id, sys, registry),
            Err(berth_vmhost::hcs_ffi::HcsError::HcsCallFailed {
                hr: 0x8037_0110,
                ..
            }) if hcs_api
                .and_then(|api| api.enumerate_compute_systems_strict(3_000).ok())
                .is_some_and(|systems| is_vm_absent_or_stopped_in_enum(vm_id, &systems)) =>
            {
                confirm_vm_stopped_and_remove(vm_id, &meta.runtime_id, sys, registry)
            }
            Err(_) if is_vm_explicitly_terminated(vm_id, &sys, hcs_api) => {
                confirm_vm_stopped_and_remove(vm_id, &meta.runtime_id, sys, registry)
            }
            Err(err) => ControlResponse::Error {
                message: err.to_string(),
            },
        }
    }

    fn relay_pipe_and_hvsocket(pipe: Arc<OverlappedPipe>, hv: Arc<HvSocketStream>) {
        relay_bidirectional(pipe, hv);
    }
}

fn main() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let cmd = parse_args(std::env::args().skip(1))?;
    match cmd {
        Command::Help => {
            print_usage();
            Ok(())
        }
        Command::ProbeHcs => {
            let report = hcs_ffi::probe_hcs();
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        #[cfg(windows)]
        Command::SelftestPipe {
            pipe,
            auth_key_file,
            mode,
            expect_bytes,
            timeout_secs,
        } => server_win::run_selftest_pipe(pipe, auth_key_file, mode, expect_bytes, timeout_secs),
        #[cfg(windows)]
        Command::SelftestVhdx { path, size_mb } => server_win::run_selftest_vhdx(path, size_mb),
        #[cfg(windows)]
        Command::CreateVhdx {
            path,
            size_mb,
            owner_sid,
        } => server_win::run_create_vhdx(path, size_mb, owner_sid),
        #[cfg(windows)]
        Command::ApplyDiskAcl {
            path,
            read_only,
            owner_sid,
        } => server_win::run_apply_disk_acl(path, read_only, owner_sid),
        #[cfg(windows)]
        Command::Serve {
            pipe,
            owner_sid,
            auth_key_file,
        } => server_win::run_serve(pipe, owner_sid, auth_key_file),
        #[cfg(not(windows))]
        Command::SelftestPipe { .. }
        | Command::SelftestVhdx { .. }
        | Command::CreateVhdx { .. }
        | Command::ApplyDiskAcl { .. }
        | Command::Serve { .. } => {
            bail!(
                "--selftest-pipe, --selftest-vhdx, --create-vhdx, --apply-disk-acl, and --serve require Windows APIs"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_supports_all_modes() {
        assert_eq!(parse_args(["--probe-hcs"]).unwrap(), Command::ProbeHcs);
        assert_eq!(
            parse_args([
                "--selftest-pipe",
                "--pipe",
                r"\\.\pipe\Berth-Selftest-42",
                "--mode",
                "echo",
                "--expect-bytes",
                "1024",
                "--timeout-secs",
                "15",
            ])
            .unwrap(),
            Command::SelftestPipe {
                pipe: Some(r"\\.\pipe\Berth-Selftest-42".into()),
                auth_key_file: None,
                mode: SelftestMode::Echo,
                expect_bytes: Some(1024),
                timeout_secs: 15,
            }
        );
        assert_eq!(
            parse_args([
                "--selftest-vhdx",
                "--path",
                r"C:\Windows\Temp\berth-phase0-fix\test.vhdx",
                "--size-mb",
                "32",
            ])
            .unwrap(),
            Command::SelftestVhdx {
                path: PathBuf::from(r"C:\Windows\Temp\berth-phase0-fix\test.vhdx"),
                size_mb: 32,
            }
        );
        assert!(parse_args(["--selftest-vhdx"]).is_err());
        assert_eq!(
            parse_args([
                "--serve",
                "--owner-sid",
                "S-1-5-21-1-2-3-1001",
                "--auth-key-file",
                r"C:\Temp\auth.key",
            ])
            .unwrap(),
            Command::Serve {
                pipe: None,
                owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
                auth_key_file: Some(PathBuf::from(r"C:\Temp\auth.key")),
            }
        );
        assert_eq!(
            parse_args([
                "--create-vhdx",
                "--path",
                r"C:\Users\alice\.local\state\berth\vm\accounts\acct-1\home.vhdx",
            ])
            .unwrap(),
            Command::CreateVhdx {
                path: PathBuf::from(
                    r"C:\Users\alice\.local\state\berth\vm\accounts\acct-1\home.vhdx"
                ),
                size_mb: 4096,
                owner_sid: None,
            }
        );
        assert_eq!(
            parse_args([
                "--create-vhdx",
                "--path",
                r"C:\Temp\home.vhdx",
                "--size-mb",
                "8192",
                "--owner-sid",
                "S-1-5-21-1-2-3-1001",
            ])
            .unwrap(),
            Command::CreateVhdx {
                path: PathBuf::from(r"C:\Temp\home.vhdx"),
                size_mb: 8192,
                owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
            }
        );
        assert!(parse_args(["--create-vhdx"]).is_err());

        assert_eq!(
            parse_args([
                "--apply-disk-acl",
                "--path",
                r"C:\Temp\base.vhdx",
                "--read-only",
            ])
            .unwrap(),
            Command::ApplyDiskAcl {
                path: PathBuf::from(r"C:\Temp\base.vhdx"),
                read_only: true,
                owner_sid: None,
            }
        );
        assert_eq!(
            parse_args(["--apply-disk-acl", "--path", r"C:\Temp\home.vhdx"]).unwrap(),
            Command::ApplyDiskAcl {
                path: PathBuf::from(r"C:\Temp\home.vhdx"),
                read_only: false,
                owner_sid: None,
            }
        );
        assert!(parse_args(["--apply-disk-acl"]).is_err());

        assert!(parse_args(["--unknown"]).is_err());
    }
}
