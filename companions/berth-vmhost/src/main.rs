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
        warm_registry: Option<PathBuf>,
        log_file: Option<PathBuf>,
        no_prewarm: bool,
        max_prewarm: usize,
    },
    Version,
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
    let mut warm_registry: Option<PathBuf> = None;
    let mut log_file: Option<PathBuf> = None;
    let mut no_prewarm = false;
    let mut max_prewarm = berth_vmhost::DEFAULT_MAX_PREWARM_VMS;
    let mut mode = SelftestMode::Ping;
    let mut expect_bytes: Option<u64> = None;
    let mut timeout_secs: u64 = 30;
    let mut vhdx_path: Option<PathBuf> = None;
    let mut size_mb: Option<u64> = None;
    let mut read_only = false;

    while i < list.len() {
        match list[i].as_str() {
            "--help" | "-h" => return Ok(Command::Help),
            "--version" | "-V" => return Ok(Command::Version),
            "--probe-hcs" => cmd_kind = Some("probe"),
            "--selftest-pipe" => cmd_kind = Some("selftest"),
            "--selftest-vhdx" => cmd_kind = Some("selftest_vhdx"),
            "--create-vhdx" => cmd_kind = Some("create_vhdx"),
            "--apply-disk-acl" => cmd_kind = Some("apply_disk_acl"),
            "--read-only" => read_only = true,
            "--serve" => cmd_kind = Some("serve"),
            "--no-prewarm" => no_prewarm = true,
            "--warm-registry" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--warm-registry requires a file path"))?;
                warm_registry = Some(PathBuf::from(v));
            }
            "--log-file" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--log-file requires a file path"))?;
                log_file = Some(PathBuf::from(v));
            }
            "--max-prewarm" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--max-prewarm requires an integer"))?;
                max_prewarm = v
                    .parse::<usize>()
                    .context("invalid --max-prewarm integer")?;
            }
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
            warm_registry,
            log_file,
            no_prewarm,
            max_prewarm,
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
           berth-vmhost --serve [--pipe <\\\\.\\pipe\\Berth\\<SID>>] [--owner-sid <SID>] [--auth-key-file <path>] [--warm-registry <path>] [--log-file <path>] [--no-prewarm] [--max-prewarm <N>]",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(windows)]
mod server_win {
    use super::SelftestMode;
    use berth_vmhost::hcs_ffi::{
        ComputeCoreApi, LinuxKernelDirectVmSpec, probe_hcs, query_vmcompute_service_state,
    };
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
        BridgeRelayHandle, ControlRequest, ControlResponse, LiveVmCheck, ManagedVmMetadata,
        ReconcileDecision, VMHOST_PROTOCOL_FEATURES, VmLifetimeDiskLock, VmRegistry,
        WarmVmRegistryFile, bridge_relay_endpoint_to_duplex, home_disk_lock_path_from_spec,
        home_disk_path_from_spec, is_hcs_clean_stopped_state, is_hcs_terminal_state,
        is_vm_absent_or_stopped_in_enum, now_unix_secs, read_control_frame,
        reconcile_existing_vm_with_policy, write_control_frame,
    };

    use anyhow::{Context, Result, bail};
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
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
                    features: VMHOST_PROTOCOL_FEATURES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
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

    struct WarmRegistryState {
        path: PathBuf,
        registry: WarmVmRegistryFile,
        /// Set when loading an existing `warm-vms.json` failed on startup
        /// (corrupt JSON, unsupported schema, or transient I/O error). While
        /// set, mutations refuse to overwrite the file so persisted entries
        /// and their generation refs are never silently discarded.
        load_error: Option<String>,
    }

    type VmLifecycleLocks = Arc<Mutex<std::collections::BTreeMap<String, Arc<Mutex<()>>>>>;
    type HcsApiSlot = Arc<Mutex<Option<Arc<ComputeCoreApi>>>>;
    type WarmRegistryStore = Arc<Mutex<Option<WarmRegistryState>>>;
    type PrewarmingVmSet = Arc<Mutex<std::collections::BTreeSet<String>>>;
    type AdmissionsGate = Arc<std::sync::RwLock<()>>;

    struct VmHubSlot {
        runtime_id: String,
        port: u32,
        hub: Arc<berth_protocol::VmMuxHub>,
        hv: Arc<HvSocketStream>,
        relay: BridgeRelayHandle,
    }

    type VmHubPool = Arc<Mutex<std::collections::HashMap<String, VmHubSlot>>>;

    fn close_vm_hub(hubs: &VmHubPool, rt: &tokio::runtime::Runtime, vm_id: &str) {
        let key = vm_id.to_ascii_lowercase();
        let removed = hubs.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        if let Some(slot) = removed {
            slot.relay.stop_immediately();
            slot.hv.shutdown_both();
            rt.block_on(slot.hub.close());
        }
    }

    /// Acquires `<store>/.lock` (matching `ImageStore::lock_store`) and
    /// validates/publishes `<store>/refs/<vm_id>.ref` so startup pre-warmed
    /// VMs are serialized against `berth vm gc`.
    /// Returns `Ok(Some((store_root, ref_path)))` if we newly created the ref,
    /// `Ok(None)` if a matching ref already existed, or `Err` if missing/conflicting.
    fn ensure_prewarm_generation_pin(
        vm_id: &str,
        generation_id: Option<&str>,
        kernel_file_path: &str,
        owner_sid: &str,
    ) -> Result<Option<(PathBuf, PathBuf)>> {
        let Some(gen_id) = generation_id.filter(|g| !g.is_empty()) else {
            bail!("persisted warm VM '{vm_id}' has no generation_id for ref pinning");
        };
        let kernel_path = Path::new(kernel_file_path);
        let Some(gen_dir) = kernel_path.parent() else {
            bail!("invalid kernel_file_path '{kernel_file_path}'");
        };
        let Some(gens_dir) = gen_dir.parent() else {
            bail!("invalid generations dir for '{kernel_file_path}'");
        };
        let Some(store_root) = gens_dir.parent() else {
            bail!("invalid image store root for '{kernel_file_path}'");
        };
        if !gens_dir
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("generations"))
        {
            bail!(
                "kernel_file_path '{kernel_file_path}' is not under an ImageStore generations dir"
            );
        }
        let store_lock = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(store_root.join(".lock"))
            .with_context(|| format!("open ImageStore lock under '{}'", store_root.display()))?;
        store_lock
            .lock()
            .with_context(|| format!("lock ImageStore under '{}'", store_root.display()))?;

        if !gen_dir.join("manifest.json").is_file() {
            bail!(
                "generation '{}' manifest missing under '{}'; skipping pre-warm",
                gen_id,
                gen_dir.display()
            );
        }
        let refs_dir = store_root.join("refs");
        std::fs::create_dir_all(&refs_dir)?;
        let ref_path = refs_dir.join(format!("{vm_id}.ref"));
        if ref_path.is_file() {
            let raw = std::fs::read_to_string(&ref_path)?;
            let val: serde_json::Value = serde_json::from_str(&raw)?;
            let existing_gen = val
                .get("generation_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if existing_gen != gen_id {
                bail!(
                    "existing ref '{}' pins generation '{existing_gen}' (persisted pre-warm expects '{gen_id}')",
                    ref_path.display()
                );
            }
            return Ok(None);
        }
        let payload = serde_json::json!({
            "vm_id": vm_id,
            "generation_id": gen_id,
            "pid": std::process::id(),
            "acquired_at": format!("{}", now_unix_secs()),
        });
        let mut bytes = serde_json::to_vec_pretty(&payload)?;
        bytes.push(b'\n');
        berth_vmhost::pipe_acl::write_protected_file_atomic(&ref_path, owner_sid, &bytes)
            .with_context(|| format!("write generation pin '{}'", ref_path.display()))?;
        Ok(Some((store_root.to_path_buf(), ref_path)))
    }

    fn rollback_prewarm_generation_pin(store_root: &Path, ref_path: &Path) {
        if let Ok(lock_f) = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(store_root.join(".lock"))
            && lock_f.lock().is_ok()
            && let Ok(raw) = std::fs::read_to_string(ref_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && val.get("pid").and_then(|v| v.as_u64()) == Some(u64::from(std::process::id()))
        {
            let _ = std::fs::remove_file(ref_path);
        }
    }

    struct PrewarmInFlightGuard {
        set: PrewarmingVmSet,
        key: String,
    }

    impl PrewarmInFlightGuard {
        fn enter(set: &PrewarmingVmSet, vm_id: &str) -> Self {
            let key = vm_id.to_ascii_lowercase();
            set.lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.clone());
            Self {
                set: Arc::clone(set),
                key,
            }
        }
    }

    impl Drop for PrewarmInFlightGuard {
        fn drop(&mut self) {
            self.set
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.key);
        }
    }

    fn get_or_load_hcs_api(slot: &HcsApiSlot) -> Option<Arc<ComputeCoreApi>> {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref api) = *guard {
            return Some(Arc::clone(api));
        }
        match ComputeCoreApi::load() {
            Ok(api) => {
                *guard = Some(Arc::clone(&api));
                Some(api)
            }
            Err(err) => {
                warn!(error = %err, "ComputeCore.dll load attempt failed");
                None
            }
        }
    }

    fn persist_warm_vm(
        store: &WarmRegistryStore,
        vm_id: &str,
        spec: &LinuxKernelDirectVmSpec,
        owner_sid: &str,
    ) -> Result<(), String> {
        let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = guard.as_mut() else {
            return Ok(());
        };
        if let Some(ref load_err) = state.load_error {
            return Err(format!(
                "warm VM registry '{}' failed to load on startup ({load_err}); refusing to overwrite until repaired or removed",
                state.path.display()
            ));
        }
        let prev = state.registry.vms.get(vm_id).cloned();
        state
            .registry
            .upsert(vm_id.to_string(), spec.clone(), now_unix_secs());
        if let Err(err) = state.registry.save_atomic(&state.path, owner_sid) {
            // Roll back in-memory registry so it stays consistent with disk.
            if let Some(old) = prev {
                state.registry.vms.insert(vm_id.to_string(), old);
            } else {
                state.registry.vms.remove(vm_id);
            }
            warn!(
                vm_id = %vm_id,
                path = %state.path.display(),
                error = %err,
                "failed persisting warm VM registry"
            );
            return Err(format!(
                "failed persisting warm VM registry '{}': {err}",
                state.path.display()
            ));
        }
        Ok(())
    }

    fn remove_persisted_warm_vm(
        store: &WarmRegistryStore,
        vm_id: &str,
        owner_sid: &str,
    ) -> Result<bool, String> {
        let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = guard.as_mut() else {
            return Ok(false);
        };
        if let Some(ref load_err) = state.load_error {
            return Err(format!(
                "warm VM registry '{}' failed to load on startup ({load_err}); refusing to overwrite until repaired or removed",
                state.path.display()
            ));
        }
        let Some(prev_record) = state.registry.vms.remove(vm_id) else {
            return Ok(false);
        };
        if let Err(err) = state.registry.save_atomic(&state.path, owner_sid) {
            // Roll back in-memory removal so state stays consistent with disk.
            state.registry.vms.insert(vm_id.to_string(), prev_record);
            warn!(
                vm_id = %vm_id,
                path = %state.path.display(),
                error = %err,
                "failed saving warm VM registry after removal"
            );
            return Err(format!(
                "VM '{vm_id}' stopped, but failed updating warm registry '{}': {err}",
                state.path.display()
            ));
        }
        Ok(true)
    }

    /// Wait briefly for an immediately-detached client pipe relay to finish
    /// decrementing `active_connections` before rejecting a sequential reattach.
    fn wait_briefly_for_idle_connections(
        registry: &Arc<Mutex<VmRegistry>>,
        vm_id: &str,
        budget: Duration,
    ) -> usize {
        let deadline = Instant::now() + budget;
        loop {
            let active = registry
                .lock()
                .map(|reg| reg.active_connections(vm_id))
                .unwrap_or(0);
            if active == 0 || Instant::now() >= deadline {
                return active;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    struct ActiveConnectionGuard {
        registry: Arc<Mutex<VmRegistry>>,
        vm_id: String,
        runtime_id: String,
    }

    impl Drop for ActiveConnectionGuard {
        fn drop(&mut self) {
            if let Ok(mut reg) = self.registry.lock() {
                reg.release_connection(&self.vm_id, &self.runtime_id);
            }
        }
    }

    fn materialize_writable_root_vhdx(
        template_path: &Path,
        dst_path: &Path,
        owner_sid: &str,
    ) -> Result<()> {
        if !template_path.is_file() {
            bail!(
                "base_template_vhdx '{}' does not exist",
                template_path.display()
            );
        }
        inspect_vhdx_file(template_path).with_context(|| {
            format!(
                "VHDX validation failed for base_template_vhdx '{}'",
                template_path.display()
            )
        })?;
        let tpl_audit = validate_disk_path_acl(template_path, owner_sid).with_context(|| {
            format!(
                "disk ACL check failed for base_template_vhdx '{}'",
                template_path.display()
            )
        })?;
        if !tpl_audit.compliant {
            bail!(
                "disk ACL non-compliant for base_template_vhdx '{}': {:?}",
                template_path.display(),
                tpl_audit.violations
            );
        }

        if let Some(parent) = dst_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir '{}'", parent.display()))?;
        }

        let expected_len = std::fs::metadata(template_path)?.len();
        let file_name = dst_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("root-rw.vhdx");
        let nonce = encode_hex(&generate_random_32()[..8]);
        let tmp_path =
            dst_path.with_file_name(format!(".{file_name}.{}.{nonce}.vhdx", std::process::id()));
        let mut cleanup = CleanupFileGuard(Some(tmp_path.clone()));

        let copied = std::fs::copy(template_path, &tmp_path).with_context(|| {
            format!(
                "copy base_template_vhdx '{}' -> '{}'",
                template_path.display(),
                tmp_path.display()
            )
        })?;
        if copied != expected_len {
            bail!(
                "cloned rootfs size mismatch for '{}' (expected {expected_len}, copied {copied})",
                dst_path.display()
            );
        }
        if let Ok(f) = std::fs::File::open(&tmp_path) {
            let _ = f.sync_all();
        }
        apply_disk_acl(&tmp_path, owner_sid, false)
            .with_context(|| format!("apply writable disk ACL to '{}'", tmp_path.display()))?;

        if dst_path.exists() {
            std::fs::remove_file(dst_path).with_context(|| {
                format!("remove stale disposable root VHDX '{}'", dst_path.display())
            })?;
        }
        std::fs::rename(&tmp_path, dst_path).with_context(|| {
            format!(
                "publish disposable root VHDX '{}' -> '{}'",
                tmp_path.display(),
                dst_path.display()
            )
        })?;
        cleanup.0 = None;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_prewarm_worker(
        owner_sid: String,
        registry: Arc<Mutex<VmRegistry>>,
        hcs_api: HcsApiSlot,
        vm_locks: VmLifecycleLocks,
        warm_store: WarmRegistryStore,
        prewarming_vms: PrewarmingVmSet,
        admissions_gate: AdmissionsGate,
        admissions_quiesced: Arc<std::sync::atomic::AtomicBool>,
        hubs: VmHubPool,
        rt: Arc<tokio::runtime::Runtime>,
        max_prewarm: usize,
    ) {
        if max_prewarm == 0 {
            return;
        }
        std::thread::spawn(move || {
            let records = {
                let guard = warm_store.lock().unwrap_or_else(|e| e.into_inner());
                match guard.as_ref() {
                    Some(state) if state.load_error.is_none() => {
                        state.registry.ordered_for_prewarm(max_prewarm)
                    }
                    _ => Vec::new(),
                }
            };
            if records.is_empty() {
                info!("warm VM registry is empty; skipping startup pre-warm");
                return;
            }

            info!(
                count = records.len(),
                max_prewarm, "waiting for vmcompute readiness before pre-warming persisted VMs"
            );

            // Right after Windows reboot (`BootTrigger`), `vmcompute` may still be
            // starting up. Poll cleanly up to 120s before pre-warming.
            let ready_deadline = Instant::now() + Duration::from_secs(120);
            loop {
                let svc_state = query_vmcompute_service_state();
                if svc_state == "Running" && get_or_load_hcs_api(&hcs_api).is_some() {
                    info!("vmcompute is Running; starting warm VM pre-warm");
                    break;
                }
                if Instant::now() >= ready_deadline {
                    warn!(
                        vmcompute_state = %svc_state,
                        "timed out waiting for vmcompute readiness; aborting startup pre-warm"
                    );
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }

            for snapshot_record in records {
                let _adm = admissions_gate.read().unwrap_or_else(|e| e.into_inner());
                if admissions_quiesced.load(std::sync::atomic::Ordering::Acquire) {
                    info!("aborting startup pre-warm because daemon admissions are quiesced");
                    return;
                }
                let vm_lock = vm_lifecycle_lock(&vm_locks, &snapshot_record.vm_id);
                let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());

                // Revalidate membership & latest spec under the per-VM lifecycle
                // lock so a VM stopped via ShutdownVm while queued is NEVER resurrected.
                let record = {
                    let guard = warm_store.lock().unwrap_or_else(|e| e.into_inner());
                    match guard
                        .as_ref()
                        .filter(|s| s.load_error.is_none())
                        .and_then(|s| s.registry.vms.get(&snapshot_record.vm_id))
                    {
                        Some(current) => current.clone(),
                        None => {
                            info!(
                                vm_id = %snapshot_record.vm_id,
                                "skipping startup pre-warm; VM was removed from warm registry"
                            );
                            continue;
                        }
                    }
                };

                let kernel_ok = Path::new(&record.spec.kernel_file_path).is_file();
                let tpl_ok = record
                    .spec
                    .base_template_vhdx
                    .as_deref()
                    .is_none_or(|p| Path::new(p).is_file());
                let disks_ok = record.spec.scsi_attachments.iter().all(|d| {
                    if d.lun == 0 && !d.read_only && record.spec.base_template_vhdx.is_some() {
                        true
                    } else {
                        Path::new(&d.path).is_file()
                    }
                });
                if !kernel_ok || !tpl_ok || !disks_ok {
                    warn!(
                        vm_id = %record.vm_id,
                        kernel_ok,
                        tpl_ok,
                        disks_ok,
                        "skipping pre-warm for persisted VM with missing image/disk files"
                    );
                    continue;
                }

                let _in_flight = PrewarmInFlightGuard::enter(&prewarming_vms, &record.vm_id);
                let resp = handle_ensure_vm(
                    &record.vm_id,
                    &record.spec,
                    false,
                    false,
                    true,
                    &owner_sid,
                    &registry,
                    &hcs_api,
                    None,
                    &hubs,
                    &rt,
                );
                match resp {
                    ControlResponse::VmReady {
                        vm_id,
                        runtime_id,
                        reused_warm,
                        ..
                    } => {
                        if !reused_warm && let Ok(mut reg) = registry.lock() {
                            reg.mark_prewarmed(&vm_id, &runtime_id);
                        }
                        info!(
                            vm_id = %vm_id,
                            runtime_id = %runtime_id,
                            reused_warm,
                            "startup pre-warm ready"
                        );
                    }
                    ControlResponse::Error { message } => {
                        warn!(
                            vm_id = %record.vm_id,
                            error = %message,
                            "startup pre-warm failed for VM"
                        );
                    }
                    other => {
                        warn!(
                            vm_id = %record.vm_id,
                            response = ?other,
                            "unexpected startup pre-warm response"
                        );
                    }
                }
            }
        });
    }

    pub fn run_serve(
        pipe_override: Option<String>,
        owner_sid_override: Option<String>,
        auth_key_file: Option<PathBuf>,
        warm_registry_override: Option<PathBuf>,
        no_prewarm: bool,
        max_prewarm: usize,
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

        // Acquire an OS-enforced exclusive zero-share file lock on the shared
        // state directory BEFORE creating the pipe or writing `vmhost.key` /
        // loading `warm-vms.json`, preventing two daemons with different
        // `--pipe` names from clobbering shared auth keys or warm registries.
        let state_lock_path = auth_key_file
            .as_ref()
            .and_then(|p| p.parent())
            .or_else(|| warm_registry_override.as_ref().and_then(|p| p.parent()))
            .map(|dir| dir.join("vmhost.state.lock"));
        let _state_lock_file = if let Some(ref lock_p) = state_lock_path {
            use std::os::windows::fs::OpenOptionsExt;
            if let Some(parent) = lock_p.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(lock_p)
                .with_context(|| {
                    format!(
                        "another berth-vmhost instance already holds shared state lock '{}'",
                        lock_p.display()
                    )
                })?;
            Some(f)
        } else {
            None
        };

        // Acquire the singleton first Named Pipe instance BEFORE writing
        // `auth_key_file` or starting pre-warm so an accidental duplicate daemon
        // launch can NEVER overwrite the running server's live auth key!
        let (first_pipe, first_sddl) =
            OverlappedPipe::create_server_instance(&pipe_path, &owner_sid, true, 255)
                .with_context(|| format!("create singleton Named Pipe instance '{pipe_path}'"))?;

        let auth_key = if let Some(ref key_path) = auth_key_file {
            let key = generate_random_32();
            write_protected_auth_key_file(key_path, &owner_sid, &key)
                .with_context(|| format!("write protected auth key file {}", key_path.display()))?;
            Some(key)
        } else {
            None
        };

        let warm_registry_path = warm_registry_override.or_else(|| {
            auth_key_file
                .as_ref()
                .map(|p| p.with_file_name("warm-vms.json"))
        });
        let warm_store: WarmRegistryStore = if let Some(path) = warm_registry_path {
            let (loaded, load_error) = match WarmVmRegistryFile::load(&path) {
                Ok(reg) => (reg, None),
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "warm VM registry could not be loaded; disabling registry writes and startup pre-warm until repaired"
                    );
                    (WarmVmRegistryFile::default(), Some(err.to_string()))
                }
            };
            Arc::new(Mutex::new(Some(WarmRegistryState {
                path,
                registry: loaded,
                load_error,
            })))
        } else {
            Arc::new(Mutex::new(None))
        };

        let hcs_api: HcsApiSlot = Arc::new(Mutex::new(ComputeCoreApi::load().ok()));
        let registry = Arc::new(Mutex::new(VmRegistry::default()));
        let vm_locks: VmLifecycleLocks = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let prewarming_vms: PrewarmingVmSet =
            Arc::new(Mutex::new(std::collections::BTreeSet::new()));
        let admissions_gate: AdmissionsGate = Arc::new(std::sync::RwLock::new(()));
        let admissions_quiesced = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("create multi-thread tokio runtime for VmMuxHub")?,
        );
        let hubs: VmHubPool = Arc::new(Mutex::new(std::collections::HashMap::new()));

        info!(
            pipe = %pipe_path,
            owner_sid = %owner_sid,
            sddl = %first_sddl,
            no_prewarm,
            max_prewarm,
            "berth-vmhost listening"
        );

        if !no_prewarm {
            spawn_prewarm_worker(
                owner_sid.clone(),
                Arc::clone(&registry),
                Arc::clone(&hcs_api),
                Arc::clone(&vm_locks),
                Arc::clone(&warm_store),
                Arc::clone(&prewarming_vms),
                Arc::clone(&admissions_gate),
                Arc::clone(&admissions_quiesced),
                Arc::clone(&hubs),
                Arc::clone(&rt),
                max_prewarm,
            );
        }

        let mut pending_first_pipe = Some(first_pipe);
        loop {
            let pipe = match pending_first_pipe.take() {
                Some(p) => p,
                None => {
                    let (p, _) =
                        OverlappedPipe::create_server_instance(&pipe_path, &owner_sid, false, 255)
                            .with_context(|| format!("create Named Pipe instance '{pipe_path}'"))?;
                    p
                }
            };
            if let Err(err) = pipe.wait_for_client(None) {
                error!(error = %err, "ConnectNamedPipe failed");
                continue;
            }

            let pipe = Arc::new(pipe);
            let owner_clone = owner_sid.clone();
            let pipe_path_clone = pipe_path.clone();
            let reg_clone = Arc::clone(&registry);
            let api_clone = Arc::clone(&hcs_api);
            let locks_clone = Arc::clone(&vm_locks);
            let warm_clone = Arc::clone(&warm_store);
            let prewarming_clone = Arc::clone(&prewarming_vms);
            let gate_clone = Arc::clone(&admissions_gate);
            let quiesced_clone = Arc::clone(&admissions_quiesced);
            let hubs_clone = Arc::clone(&hubs);
            let rt_clone = Arc::clone(&rt);

            std::thread::spawn(move || {
                if let Err(err) = handle_client(
                    pipe,
                    &owner_clone,
                    &pipe_path_clone,
                    auth_key.as_ref(),
                    reg_clone,
                    api_clone,
                    locks_clone,
                    warm_clone,
                    prewarming_clone,
                    gate_clone,
                    quiesced_clone,
                    hubs_clone,
                    rt_clone,
                ) {
                    warn!(error = %err, "client session ended with error");
                }
            });
        }
    }

    fn vm_lifecycle_lock(locks: &VmLifecycleLocks, vm_id: &str) -> Arc<Mutex<()>> {
        let key = vm_id.to_ascii_lowercase();
        let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_client(
        pipe: Arc<OverlappedPipe>,
        owner_sid: &str,
        pipe_path: &str,
        auth_key: Option<&[u8; 32]>,
        registry: Arc<Mutex<VmRegistry>>,
        hcs_api: HcsApiSlot,
        vm_locks: VmLifecycleLocks,
        warm_store: WarmRegistryStore,
        prewarming_vms: PrewarmingVmSet,
        admissions_gate: AdmissionsGate,
        admissions_quiesced: Arc<std::sync::atomic::AtomicBool>,
        hubs: VmHubPool,
        rt: Arc<tokio::runtime::Runtime>,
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
                        features: VMHOST_PROTOCOL_FEATURES
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect(),
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::EnsureVm {
                    vm_id,
                    spec,
                    recycle_if_idle,
                    persist_warm,
                } => {
                    let _adm = admissions_gate.read().unwrap_or_else(|e| e.into_inner());
                    let resp = if admissions_quiesced.load(std::sync::atomic::Ordering::Acquire) {
                        ControlResponse::Error {
                            message: "berth-vmhost is quiesced for service uninstall".to_string(),
                        }
                    } else {
                        let vm_lock = vm_lifecycle_lock(&vm_locks, &vm_id);
                        let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());
                        handle_ensure_vm(
                            &vm_id,
                            &spec,
                            recycle_if_idle,
                            persist_warm,
                            false,
                            owner_sid,
                            &registry,
                            &hcs_api,
                            Some(&warm_store),
                            &hubs,
                            &rt,
                        )
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::Quiesce { enable } => {
                    let resp = if !enable {
                        admissions_quiesced.store(false, std::sync::atomic::Ordering::Release);
                        ControlResponse::Ok
                    } else {
                        admissions_quiesced.store(true, std::sync::atomic::Ordering::Release);
                        // Drain every in-flight EnsureVm / prewarm before verifying zero live VMs.
                        let _drain_guard =
                            admissions_gate.write().unwrap_or_else(|e| e.into_inner());
                        let managed = registry
                            .lock()
                            .map_err(|_| anyhow::anyhow!("registry mutex poisoned"))?
                            .list_metadata();
                        let active: usize = managed.iter().map(|m| m.active_connections).sum();
                        let running_managed = managed
                            .iter()
                            .filter(|m| m.state.eq_ignore_ascii_case("Running"))
                            .count();
                        let in_flight = prewarming_vms
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .len();
                        if active > 0 || running_managed > 0 || in_flight > 0 {
                            admissions_quiesced.store(false, std::sync::atomic::Ordering::Release);
                            ControlResponse::Error {
                                message: format!(
                                    "cannot quiesce berth-vmhost: active_sessions={active}, running_vms={running_managed}, prewarming={in_flight}; run `berth vm stop --all` first or pass --force"
                                ),
                            }
                        } else {
                            ControlResponse::Ok
                        }
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::ShutdownVm {
                    vm_id,
                    force,
                    persisted_only,
                    expected_runtime_id,
                } => {
                    let vm_lock = vm_lifecycle_lock(&vm_locks, &vm_id);
                    let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let resp = handle_shutdown_vm(
                        &vm_id,
                        force,
                        persisted_only,
                        expected_runtime_id.as_deref(),
                        owner_sid,
                        &registry,
                        &hcs_api,
                        &warm_store,
                        &hubs,
                        &rt,
                    );
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::ShutdownVmBound {
                    vm_id,
                    force,
                    persisted_only,
                    expected_runtime_id,
                } => {
                    let vm_lock = vm_lifecycle_lock(&vm_locks, &vm_id);
                    let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let resp = if expected_runtime_id.trim().is_empty() {
                        ControlResponse::Error {
                            message: format!(
                                "ShutdownVmBound for '{vm_id}' requires non-empty expected_runtime_id"
                            ),
                        }
                    } else {
                        handle_shutdown_vm(
                            &vm_id,
                            force,
                            persisted_only,
                            Some(expected_runtime_id.as_str()),
                            owner_sid,
                            &registry,
                            &hcs_api,
                            &warm_store,
                            &hubs,
                            &rt,
                        )
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::ListVms => {
                    let registry_err = warm_store
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().and_then(|s| s.load_error.clone()));
                    let resp = if let Some(load_err) = registry_err {
                        ControlResponse::Error {
                            message: format!(
                                "warm VM registry failed to load on startup ({load_err}); cannot confirm VM absence until repaired or removed"
                            ),
                        }
                    } else {
                        match get_or_load_hcs_api(&hcs_api) {
                            Some(api) => match api.enumerate_compute_systems_strict(5_000) {
                                Ok(hcs_systems) => {
                                    // Reconcile any confirmed terminated HCS VMs inside their
                                    // lifecycle lock so stale lifetime disk locks are released
                                    // before reporting inventory or blocking subsequent EnsureVm!
                                    let snapshot_managed = registry
                                        .lock()
                                        .map_err(|_| anyhow::anyhow!("registry mutex poisoned"))?
                                        .list_metadata();
                                    for item in snapshot_managed {
                                        if item.active_connections > 0 {
                                            continue;
                                        }
                                        let hcs_match = hcs_systems
                                            .iter()
                                            .find(|s| s.id.eq_ignore_ascii_case(&item.vm_id));
                                        let looks_terminal = match hcs_match {
                                            None => true,
                                            Some(sys) => is_hcs_terminal_state(&sys.state),
                                        };
                                        if !looks_terminal {
                                            continue;
                                        }
                                        let vm_lock = vm_lifecycle_lock(&vm_locks, &item.vm_id);
                                        let Ok(_vm_guard) = vm_lock.try_lock() else {
                                            continue;
                                        };
                                        let entry_opt = registry.lock().ok().and_then(|reg| {
                                            if reg.active_connections(&item.vm_id) > 0 {
                                                return None;
                                            }
                                            reg.get_entry(&item.vm_id)
                                        });
                                        if let Some((live_meta, live_handle)) = entry_opt
                                            && live_meta.runtime_id == item.runtime_id
                                            && is_vm_explicitly_terminated(
                                                &item.vm_id,
                                                &live_handle,
                                                Some(&api),
                                            )
                                        {
                                            close_vm_hub(&hubs, &rt, &item.vm_id);
                                            let removed =
                                                registry.lock().ok().and_then(|mut reg| {
                                                    if reg.active_connections(&item.vm_id) > 0 {
                                                        return None;
                                                    }
                                                    reg.remove_if_runtime_matches(
                                                        &item.vm_id,
                                                        &live_meta.runtime_id,
                                                    )
                                                });
                                            drop(live_handle);
                                            if let Some((h, disk_lock)) = removed {
                                                drop(h);
                                                drop(disk_lock);
                                            }
                                        }
                                    }

                                    let mut managed = registry
                                        .lock()
                                        .map_err(|_| anyhow::anyhow!("registry mutex poisoned"))?
                                        .list_metadata();
                                    let in_flight = prewarming_vms
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .clone();
                                    if let Ok(guard) = warm_store.lock()
                                        && let Some(state) = guard.as_ref()
                                        && state.load_error.is_none()
                                    {
                                        for (vm_id, rec) in &state.registry.vms {
                                            if managed
                                                .iter()
                                                .any(|m| m.vm_id.eq_ignore_ascii_case(vm_id))
                                            {
                                                continue;
                                            }
                                            let digest = rec
                                                .spec
                                                .normalized_spec_digest()
                                                .unwrap_or_default();
                                            let entry_state = if in_flight
                                                .contains(&vm_id.to_ascii_lowercase())
                                            {
                                                "Prewarming"
                                            } else {
                                                "Persisted"
                                            };
                                            managed.push(ManagedVmMetadata {
                                                vm_id: vm_id.clone(),
                                                runtime_id: String::new(),
                                                state: entry_state.to_string(),
                                                allowed_ports: rec
                                                    .spec
                                                    .vsock_ports
                                                    .iter()
                                                    .copied()
                                                    .collect(),
                                                spec_digest: digest,
                                                generation_id: rec.spec.generation_id.clone(),
                                                timezone: rec.spec.timezone.clone(),
                                                locale: rec.spec.locale.clone(),
                                                country_code: rec.spec.country_code.clone(),
                                                hostname: rec.spec.hostname.clone(),
                                                active_connections: 0,
                                                last_used_unix: rec.updated_at_unix,
                                                prewarmed: false,
                                                home_disk_path: home_disk_path_from_spec(&rec.spec),
                                            });
                                        }
                                    }
                                    ControlResponse::VmList {
                                        managed,
                                        hcs_systems,
                                    }
                                }
                                Err(err) => ControlResponse::Error {
                                    message: format!(
                                        "failed enumerating HCS compute systems: {err}"
                                    ),
                                },
                            },
                            None => ControlResponse::Error {
                                message: "HCS API (computecore.dll) is unavailable".to_string(),
                            },
                        }
                    };
                    let mut writer = PipeIoAdapter(&pipe);
                    write_control_frame(&mut writer, &resp)?;
                }
                ControlRequest::OpenHvSocket {
                    vm_id,
                    port,
                    expected_runtime_id,
                } => {
                    let vm_lock = vm_lifecycle_lock(&vm_locks, &vm_id);
                    let acquired = {
                        let _vm_guard = vm_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let target = {
                            let mut reg = registry
                                .lock()
                                .map_err(|_| anyhow::anyhow!("registry mutex poisoned"))?;
                            reg.try_acquire_connection(&vm_id, port, expected_runtime_id.as_deref())
                        };
                        match target {
                            Err(err) => Err(err),
                            Ok((runtime_id, service_guid)) => {
                                // RAII guard ensures active_connections decrements on ANY connect/write/hub exit.
                                let conn_guard = ActiveConnectionGuard {
                                    registry: Arc::clone(&registry),
                                    vm_id: vm_id.clone(),
                                    runtime_id: runtime_id.to_string(),
                                };
                                let key = vm_id.to_ascii_lowercase();
                                let runtime_id_str = runtime_id.to_string();
                                enum HubLookup {
                                    Reuse(Arc<berth_protocol::VmMuxHub>),
                                    Busy(String),
                                    ConnectFresh,
                                }
                                let lookup = {
                                    let map = hubs.lock().unwrap_or_else(|e| e.into_inner());
                                    match map.get(&key) {
                                        Some(slot) if slot.runtime_id == runtime_id_str => {
                                            if slot.hub.is_drained_and_idle() {
                                                HubLookup::ConnectFresh
                                            } else if slot.hub.is_shutting_down()
                                                || slot.hub.is_upstream_closed()
                                            {
                                                HubLookup::Busy(format!(
                                                    "VM '{vm_id}' is busy (graceful shutdown or terminal frame drain in progress)"
                                                ))
                                            } else if slot.port == port {
                                                HubLookup::Reuse(Arc::clone(&slot.hub))
                                            } else if slot.hub.active_clients() > 0 {
                                                HubLookup::Busy(format!(
                                                    "VM '{vm_id}' is busy ({} active session(s) connected on port {})",
                                                    slot.hub.active_clients(),
                                                    slot.port
                                                ))
                                            } else {
                                                HubLookup::ConnectFresh
                                            }
                                        }
                                        _ => HubLookup::ConnectFresh,
                                    }
                                };
                                match lookup {
                                    HubLookup::Reuse(hub) => match hub.reserve_client() {
                                        Ok(reservation) => Ok((
                                            runtime_id,
                                            service_guid,
                                            conn_guard,
                                            hub,
                                            reservation,
                                        )),
                                        Err(err) => Err(anyhow::anyhow!(
                                            "VM '{vm_id}' is busy (hub admission rejected: {err})"
                                        )),
                                    },
                                    HubLookup::Busy(msg) => Err(anyhow::anyhow!(msg)),
                                    HubLookup::ConnectFresh => {
                                        close_vm_hub(&hubs, &rt, &vm_id);
                                        match HvSocketStream::connect_vsock_port(runtime_id, port) {
                                            Ok(hv_stream) => {
                                                let hv = Arc::new(hv_stream);
                                                let (hv_duplex, hv_relay) =
                                                    bridge_relay_endpoint_to_duplex(
                                                        Arc::clone(&hv),
                                                        rt.handle().clone(),
                                                    );
                                                let new_hub = {
                                                    let _enter = rt.enter();
                                                    let mux = berth_protocol::StreamMux::new_client(
                                                        hv_duplex,
                                                    );
                                                    berth_protocol::VmMuxHub::new(mux)
                                                };
                                                let reservation =
                                                    new_hub.reserve_client().map_err(|err| {
                                                        anyhow::anyhow!(
                                                            "VM '{vm_id}' is busy (fresh hub admission rejected: {err})"
                                                        )
                                                    })?;
                                                hubs.lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .insert(
                                                        key,
                                                        VmHubSlot {
                                                            runtime_id: runtime_id_str,
                                                            port,
                                                            hub: Arc::clone(&new_hub),
                                                            hv,
                                                            relay: hv_relay,
                                                        },
                                                    );
                                                Ok((
                                                    runtime_id,
                                                    service_guid,
                                                    conn_guard,
                                                    new_hub,
                                                    reservation,
                                                ))
                                            }
                                            Err(err) => Err(anyhow::anyhow!(
                                                "AF_HYPERV connect({runtime_id}, port={port}) failed: {err}"
                                            )),
                                        }
                                    }
                                }
                            }
                        }
                    };
                    let (runtime_id, service_guid, _conn_guard, hub, reservation) = match acquired {
                        Ok(v) => v,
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

                    {
                        let mut writer = PipeIoAdapter(&pipe);
                        write_control_frame(
                            &mut writer,
                            &ControlResponse::StreamReady {
                                vm_id,
                                runtime_id: runtime_id.to_string(),
                                port,
                                service_guid,
                                features: VMHOST_PROTOCOL_FEATURES
                                    .iter()
                                    .map(|s| (*s).to_string())
                                    .collect(),
                            },
                        )?;
                    }

                    let (pipe_duplex, pipe_relay) =
                        bridge_relay_endpoint_to_duplex(Arc::clone(&pipe), rt.handle().clone());
                    let _ = rt.block_on(hub.serve_reserved_client(reservation, pipe_duplex));
                    // Wait boundedly for any queued outbound bytes (e.g. terminal
                    // `__shutdown_ready__`) to drain into the Named Pipe BEFORE
                    // cancelling the blocked pipe reader thread!
                    pipe_relay.drain_writer_and_stop(Duration::from_secs(2));
                    break;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ensure_vm(
        vm_id: &str,
        spec: &LinuxKernelDirectVmSpec,
        recycle_if_idle: bool,
        persist_warm: bool,
        is_prewarm: bool,
        owner_sid: &str,
        registry: &Arc<Mutex<VmRegistry>>,
        hcs_api: &HcsApiSlot,
        warm_store: Option<&WarmRegistryStore>,
        hubs: &VmHubPool,
        rt: &tokio::runtime::Runtime,
    ) -> ControlResponse {
        let Some(api) = get_or_load_hcs_api(hcs_api) else {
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

        // Reconcile against live HCS state + normalized spec digest + active connection count.
        let existing = registry.lock().ok().and_then(|reg| reg.get_entry(vm_id));

        if let Some((existing_meta, existing_handle)) = existing {
            let active_conns = if !existing_meta.spec_digest.is_empty()
                && existing_meta.spec_digest == desired_digest
            {
                registry
                    .lock()
                    .map(|reg| reg.active_connections(vm_id))
                    .unwrap_or(0)
            } else {
                wait_briefly_for_idle_connections(registry, vm_id, Duration::from_millis(500))
            };
            let live = match existing_handle.get_properties(10_000) {
                Ok(props) => LiveVmCheck::Properties(props),
                Err(err) => {
                    if is_vm_explicitly_terminated(vm_id, &existing_handle, Some(&api)) {
                        LiveVmCheck::Properties(berth_vmhost::hcs_ffi::HcsComputeSystemInfo {
                            id: vm_id.to_string(),
                            system_type: "VirtualMachine".to_string(),
                            owner: "berth-vmhost".to_string(),
                            state: "Stopped".to_string(),
                            runtime_id: Some(existing_meta.runtime_id.clone()),
                        })
                    } else {
                        LiveVmCheck::Unavailable(err.to_string())
                    }
                }
            };
            match reconcile_existing_vm_with_policy(
                &existing_meta,
                &desired_digest,
                live,
                active_conns,
                recycle_if_idle,
            ) {
                ReconcileDecision::ReuseRunning {
                    runtime_id,
                    state,
                    allowed_ports,
                } => {
                    if let Ok(mut reg) = registry.lock() {
                        reg.update_live_state(vm_id, &runtime_id, state.clone());
                    }
                    if persist_warm
                        && let Some(store) = warm_store
                        && let Err(message) = persist_warm_vm(store, vm_id, spec, owner_sid)
                    {
                        return ControlResponse::Error { message };
                    }
                    return ControlResponse::VmReady {
                        vm_id: vm_id.to_string(),
                        runtime_id,
                        state,
                        allowed_ports,
                        reused_warm: true,
                    };
                }
                ReconcileDecision::Busy { message }
                | ReconcileDecision::SpecMismatch { message } => {
                    return ControlResponse::Error { message };
                }
                ReconcileDecision::Recreate {
                    reason,
                    terminate_existing,
                } => {
                    warn!(
                        vm_id = %vm_id,
                        reason = %reason,
                        "existing VM requires recycle/recreate; tearing down before clean boot"
                    );
                    close_vm_hub(hubs, rt, vm_id);
                    if terminate_existing {
                        let term_res = existing_handle
                            .shutdown(5_000)
                            .or_else(|_| existing_handle.terminate(15_000));
                        if let Err(term_err) = term_res
                            && !is_vm_explicitly_terminated(vm_id, &existing_handle, Some(&api))
                        {
                            return ControlResponse::Error {
                                message: format!(
                                    "failed confirming termination of VM '{vm_id}' during recycle ({term_err}); retaining VM tracking and lifetime disk lock"
                                ),
                            };
                        }
                    }
                    let removed_prior = registry.lock().ok().and_then(|mut reg| {
                        reg.remove_if_runtime_matches(vm_id, &existing_meta.runtime_id)
                    });
                    drop(existing_handle);
                    // Drop the prior HCS handle BEFORE releasing its lifetime disk lock!
                    if let Some((h, disk_lock)) = removed_prior {
                        drop(h);
                        drop(disk_lock);
                    }
                }
            }
        } else if let Ok(orphan) = api.open_compute_system(vm_id) {
            // An HCS compute system with this ID already exists outside our in-memory
            // registry (e.g., across a daemon restart). Only clean up when HCS
            // affirmatively reports an explicit terminal state; fail closed on
            // Running, Paused, transitional, or unreadable property queries!
            match orphan.get_properties(10_000) {
                Ok(props) => {
                    let is_terminal = props.state.eq_ignore_ascii_case("Stopped")
                        || props.state.eq_ignore_ascii_case("Off")
                        || props.state.eq_ignore_ascii_case("Terminated")
                        || props.state.eq_ignore_ascii_case("Exited")
                        || props.state.eq_ignore_ascii_case("Aborted");
                    if !is_terminal {
                        return ControlResponse::Error {
                            message: format!(
                                "VM '{vm_id}' already exists in HCS in non-terminal state '{}' (runtime_id={}) with untracked spec; shut it down explicitly before recreating",
                                props.state,
                                props.runtime_id.as_deref().unwrap_or("<unknown>")
                            ),
                        };
                    }
                    warn!(
                        vm_id = %vm_id,
                        state = %props.state,
                        "cleaning up confirmed terminal untracked HCS VM before recreate"
                    );
                    let _ = orphan.terminate(10_000);
                    drop(orphan);
                }
                Err(err) => {
                    if is_vm_explicitly_terminated(vm_id, &orphan, Some(&api)) {
                        warn!(
                            vm_id = %vm_id,
                            error = %err,
                            "cleaning up affirmatively terminated untracked HCS VM before recreate"
                        );
                        drop(orphan);
                    } else {
                        return ControlResponse::Error {
                            message: format!(
                                "VM '{vm_id}' exists in HCS as an untracked system whose properties could not be read ({err}); refusing to terminate until confirmed stopped"
                            ),
                        };
                    }
                }
            }
        }

        // For startup pre-warm, follow the identical `.session.lock` -> `<home>.lock`
        // lock order before validating/publishing the ImageStore generation pin so
        // concurrent direct-mode or CLI launches can NEVER race pin acquisition!
        let _prewarm_session_lock = if is_prewarm {
            match berth_vmhost::session_lock_path_from_spec(&effective_spec) {
                Some(lock_path) => match VmLifetimeDiskLock::acquire_lock_path(&lock_path) {
                    Ok(lock) => Some(lock),
                    Err(err) => {
                        return ControlResponse::Error {
                            message: err.to_string(),
                        };
                    }
                },
                None => None,
            }
        } else {
            None
        };

        // Acquire the VM-lifetime exclusive `<home.vhdx>.lock` BEFORE validating
        // pre-warm pins, cloning writable rootfs, or starting HCS so direct-mode
        // (`BERTH_VM_NO_WARM=1`) launches can NEVER race rootfs preparation or image pins.
        let lifetime_disk_lock = match home_disk_lock_path_from_spec(&effective_spec) {
            Some(lock_path) => match VmLifetimeDiskLock::acquire_lock_path(&lock_path) {
                Ok(lock) => Some(lock),
                Err(err) => {
                    return ControlResponse::Error {
                        message: err.to_string(),
                    };
                }
            },
            None => None,
        };

        struct PrewarmPinRollbackGuard(Option<(PathBuf, PathBuf)>);
        impl Drop for PrewarmPinRollbackGuard {
            fn drop(&mut self) {
                if let Some((store_root, ref_path)) = self.0.take() {
                    rollback_prewarm_generation_pin(&store_root, &ref_path);
                }
            }
        }
        let mut prewarm_pin_guard = if is_prewarm {
            match ensure_prewarm_generation_pin(
                vm_id,
                effective_spec.generation_id.as_deref(),
                &effective_spec.kernel_file_path,
                owner_sid,
            ) {
                Ok(created_ref) => PrewarmPinRollbackGuard(created_ref),
                Err(err) => {
                    return ControlResponse::Error {
                        message: format!(
                            "skipping startup pre-warm for '{vm_id}': generation pin validation failed ({err})"
                        ),
                    };
                }
            }
        } else {
            PrewarmPinRollbackGuard(None)
        };

        // Materialize/refresh disposable writable LUN 0 clone natively on Windows
        // ONLY when cold-booting, recycling, or pre-warming (never on warm reuse!).
        if let Some(ref tpl_str) = effective_spec.base_template_vhdx
            && let Some(lun0) = effective_spec
                .scsi_attachments
                .iter()
                .find(|d| d.lun == 0 && !d.read_only)
            && let Err(err) =
                materialize_writable_root_vhdx(Path::new(tpl_str), Path::new(&lun0.path), owner_sid)
        {
            return ControlResponse::Error {
                message: format!("failed preparing writable root VHDX '{}': {err}", lun0.path),
            };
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
            generation_id: effective_spec.generation_id.clone(),
            timezone: effective_spec.timezone.clone(),
            locale: effective_spec.locale.clone(),
            country_code: effective_spec.country_code.clone(),
            hostname: effective_spec.hostname.clone(),
            active_connections: 0,
            last_used_unix: now_unix_secs(),
            prewarmed: is_prewarm,
            home_disk_path: home_disk_path_from_spec(&effective_spec),
        };

        let system_for_rollback = Arc::clone(&system);
        if let Ok(mut reg) = registry.lock() {
            reg.insert_running(meta, system, lifetime_disk_lock);
        }

        if persist_warm
            && let Some(store) = warm_store
            && let Err(message) = persist_warm_vm(store, vm_id, spec, owner_sid)
        {
            // This VM was just freshly created in this call (no user sessions);
            // confirm HCS termination BEFORE removing registry tracking or
            // releasing the lifetime disk lock!
            let term_res = system_for_rollback.terminate(10_000);
            let confirmed_terminated = term_res.is_ok()
                || is_vm_explicitly_terminated(vm_id, &system_for_rollback, Some(&api));
            if !confirmed_terminated {
                // Keep VM + lifetime_disk_lock tracked in registry and keep the
                // generation pin intact while HCS termination remains unconfirmed.
                prewarm_pin_guard.0 = None;
                let term_err = term_res
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown termination error".to_string());
                return ControlResponse::Error {
                    message: format!(
                        "{message}; additionally failed confirming rollback termination of VM '{vm_id}' ({term_err}) — retaining VM tracking and lifetime disk lock"
                    ),
                };
            }
            let removed = registry
                .lock()
                .ok()
                .and_then(|mut reg| reg.remove_if_runtime_matches(vm_id, &runtime_id.to_string()));
            drop(system_for_rollback);
            if let Some((h, disk_lock)) = removed {
                drop(h);
                drop(disk_lock);
            }
            return ControlResponse::Error { message };
        }

        // VM is now running and registered; disarm pre-warm pin rollback!
        prewarm_pin_guard.0 = None;

        ControlResponse::VmReady {
            vm_id: vm_id.to_string(),
            runtime_id: runtime_id.to_string(),
            state: props.state,
            allowed_ports: allowed_ports.into_iter().collect(),
            reused_warm: false,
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

    /// Returns true ONLY when HCS affirmatively reports the exact VM runtime
    /// (`expected_runtime_id`) in a clean stopped state (`Stopped`/`Off`/`Exited`,
    /// NEVER `Aborted`, `Terminated`, absent, or a replacement runtime sharing
    /// the same `vm_id`).
    fn is_vm_cleanly_stopped(
        vm_id: &str,
        expected_runtime_id: &str,
        sys: &berth_vmhost::hcs_ffi::HcsComputeSystem,
        hcs_api: Option<&Arc<ComputeCoreApi>>,
    ) -> bool {
        if let Ok(props) = sys.get_properties(3_000) {
            return is_hcs_clean_stopped_state(&props.state);
        }
        let exp_norm = expected_runtime_id
            .trim()
            .trim_matches(|c| c == '{' || c == '}');
        if exp_norm.is_empty() {
            return false;
        }
        if let Some(api) = hcs_api
            && let Ok(systems) = api.enumerate_compute_systems_strict(3_000)
            && let Some(entry) = systems.iter().find(|s| {
                s.id.eq_ignore_ascii_case(vm_id)
                    && s.runtime_id.as_deref().is_some_and(|rid| {
                        rid.trim()
                            .trim_matches(|c| c == '{' || c == '}')
                            .eq_ignore_ascii_case(exp_norm)
                    })
            })
        {
            return is_hcs_clean_stopped_state(&entry.state);
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn confirm_vm_stopped_and_remove(
        vm_id: &str,
        runtime_id: &str,
        owner_sid: &str,
        forced: Option<bool>,
        sys: Arc<berth_vmhost::hcs_ffi::HcsComputeSystem>,
        registry: &Arc<Mutex<VmRegistry>>,
        warm_store: &WarmRegistryStore,
        hubs: &VmHubPool,
        rt: &tokio::runtime::Runtime,
    ) -> ControlResponse {
        close_vm_hub(hubs, rt, vm_id);
        let removed = registry
            .lock()
            .ok()
            .and_then(|mut reg| reg.remove_if_runtime_matches(vm_id, runtime_id));
        let was_removed = removed.is_some();
        // Drop both HCS handles synchronously BEFORE releasing the lifetime disk
        // lock and BEFORE writing `VmStopped` so `HcsCloseComputeSystem` releases
        // VHDX handles before the caller acquires `<home.vhdx>.lock` for cleanup.
        drop(sys);
        if let Some((h, disk_lock)) = removed {
            drop(h);
            drop(disk_lock);
        }
        if was_removed {
            if let Err(err) = remove_persisted_warm_vm(warm_store, vm_id, owner_sid) {
                return ControlResponse::Error { message: err };
            }
            ControlResponse::VmStopped {
                vm_id: vm_id.to_string(),
                forced,
            }
        } else {
            ControlResponse::Error {
                message: format!(
                    "VM '{vm_id}' runtime changed concurrently during shutdown; refusing to confirm VmStopped"
                ),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn handle_shutdown_vm(
        vm_id: &str,
        force: bool,
        persisted_only: bool,
        expected_runtime_id: Option<&str>,
        owner_sid: &str,
        registry: &Arc<Mutex<VmRegistry>>,
        hcs_api: &HcsApiSlot,
        warm_store: &WarmRegistryStore,
        hubs: &VmHubPool,
        rt: &tokio::runtime::Runtime,
    ) -> ControlResponse {
        let api_opt = get_or_load_hcs_api(hcs_api);
        // Clone the handle without removing it from `VmRegistry` until
        // termination is explicitly confirmed, so a failed shutdown leaves
        // the handle available for forced escalation / retry.
        let entry = registry.lock().ok().and_then(|reg| reg.get_entry(vm_id));
        if persisted_only && entry.is_some() {
            return ControlResponse::Error {
                message: format!(
                    "VM '{vm_id}' is busy (already Running after pre-warm); refusing persisted-only cancellation without guest shutdown handshake"
                ),
            };
        }
        let Some((meta, sys)) = entry else {
            // Authoritatively check HCS before treating an untracked VM as
            // absent so live untracked HCS systems can NEVER be unpinned!
            let Some(ref api) = api_opt else {
                return ControlResponse::Error {
                    message: format!(
                        "HCS API unavailable; cannot confirm absence of untracked VM '{vm_id}'"
                    ),
                };
            };
            let hcs_systems = match api.enumerate_compute_systems_strict(5_000) {
                Ok(list) => list,
                Err(err) => {
                    return ControlResponse::Error {
                        message: format!(
                            "failed enumerating HCS compute systems while stopping '{vm_id}': {err}"
                        ),
                    };
                }
            };
            if let Some(untracked) = hcs_systems
                .iter()
                .find(|s| s.id.eq_ignore_ascii_case(vm_id))
            {
                // Verify Berth ownership and VirtualMachine type so we NEVER
                // terminate an unrelated Windows/WSL/container compute system!
                if !untracked.owner.eq_ignore_ascii_case("berth-vmhost")
                    || !untracked.system_type.eq_ignore_ascii_case("VirtualMachine")
                {
                    return ControlResponse::Error {
                        message: format!(
                            "refusing to stop HCS system '{vm_id}': owned by '{}' (type='{}'), not Berth (`berth-vmhost` VirtualMachine)",
                            untracked.owner, untracked.system_type
                        ),
                    };
                }
                let is_terminal = is_hcs_terminal_state(&untracked.state);
                // P1 #16: Verify `expected_runtime_id` on untracked HCS VMs BEFORE
                // terminating so a stale shutdown after daemon restart can NEVER
                // kill a replacement runtime sharing the same `vm_id`!
                if let Some(exp_rid) = expected_runtime_id.map(str::trim).filter(|s| !s.is_empty())
                    && !is_terminal
                {
                    let live_rid = untracked
                        .runtime_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if live_rid.is_none_or(|rid| !rid.eq_ignore_ascii_case(exp_rid)) {
                        return ControlResponse::Error {
                            message: format!(
                                "untracked HCS VM '{vm_id}' runtime_id mismatch (expected '{exp_rid}', live '{}'); refusing to terminate replacement runtime",
                                live_rid.unwrap_or("<unknown>")
                            ),
                        };
                    }
                }
                if persisted_only && !is_terminal {
                    return ControlResponse::Error {
                        message: format!(
                            "VM '{vm_id}' is busy (live untracked HCS instance '{}'); refusing persisted-only cancellation",
                            untracked.state
                        ),
                    };
                }
                if !force && !is_terminal {
                    return ControlResponse::Error {
                        message: format!(
                            "VM '{vm_id}' exists in HCS as an untracked Berth VM (state='{}'); pass force=true to terminate",
                            untracked.state
                        ),
                    };
                }
                if persisted_only && is_terminal {
                    close_vm_hub(hubs, rt, vm_id);
                    if let Err(message) = remove_persisted_warm_vm(warm_store, vm_id, owner_sid) {
                        return ControlResponse::Error { message };
                    }
                    return ControlResponse::VmStopped {
                        vm_id: vm_id.to_string(),
                        forced: Some(false),
                    };
                }
                if let Ok(orphan) = api.open_compute_system(vm_id) {
                    close_vm_hub(hubs, rt, vm_id);
                    let _ = orphan.terminate(15_000);
                    if !is_vm_explicitly_terminated(vm_id, &orphan, Some(api)) {
                        return ControlResponse::Error {
                            message: format!(
                                "failed confirming termination of untracked HCS VM '{vm_id}'"
                            ),
                        };
                    }
                    drop(orphan);
                } else if !is_terminal {
                    return ControlResponse::Error {
                        message: format!(
                            "failed opening untracked live HCS VM '{vm_id}' for termination"
                        ),
                    };
                }
                close_vm_hub(hubs, rt, vm_id);
                if let Err(message) = remove_persisted_warm_vm(warm_store, vm_id, owner_sid) {
                    return ControlResponse::Error { message };
                }
                return ControlResponse::VmStopped {
                    vm_id: vm_id.to_string(),
                    forced: Some(true),
                };
            }
            close_vm_hub(hubs, rt, vm_id);
            // Metadata-only removal of an absent/persisted entry did NOT observe
            // a live graceful shutdown: emit `forced: None` (fail-closed).
            return match remove_persisted_warm_vm(warm_store, vm_id, owner_sid) {
                Ok(true) => ControlResponse::VmStopped {
                    vm_id: vm_id.to_string(),
                    forced: None,
                },
                Ok(false) => ControlResponse::Error {
                    message: format!("VM '{vm_id}' is not managed by this daemon"),
                },
                Err(message) => ControlResponse::Error { message },
            };
        };
        if let Some(exp_rid) = expected_runtime_id.map(str::trim).filter(|s| !s.is_empty())
            && !meta.runtime_id.is_empty()
            && !meta.runtime_id.eq_ignore_ascii_case(exp_rid)
        {
            return ControlResponse::Error {
                message: format!(
                    "VM '{vm_id}' runtime_id changed (expected '{exp_rid}', live '{}'); refusing to terminate replacement runtime",
                    meta.runtime_id
                ),
            };
        }
        if !force {
            let active =
                wait_briefly_for_idle_connections(registry, vm_id, Duration::from_millis(500));
            if active > 0 {
                return ControlResponse::Error {
                    message: format!(
                        "VM '{vm_id}' is busy ({active} active session(s) connected); close active sessions or pass force=true"
                    ),
                };
            }
            // Give `berth-guestd`'s `LINUX_REBOOT_CMD_POWER_OFF` a short window
            // to transition the HCS VM cleanly to an explicit terminal state
            // before falling back to `HcsShutDownComputeSystem` / `HcsTerminateComputeSystem`.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                if is_vm_explicitly_terminated(vm_id, &sys, api_opt.as_ref()) {
                    let forced_outcome =
                        if is_vm_cleanly_stopped(vm_id, &meta.runtime_id, &sys, api_opt.as_ref()) {
                            Some(false)
                        } else {
                            None
                        };
                    return confirm_vm_stopped_and_remove(
                        vm_id,
                        &meta.runtime_id,
                        owner_sid,
                        forced_outcome,
                        sys,
                        registry,
                        warm_store,
                        hubs,
                        rt,
                    );
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        close_vm_hub(hubs, rt, vm_id);
        let (res, forced_outcome): (Result<(), _>, Option<bool>) = if force {
            (sys.terminate(15_000), Some(true))
        } else {
            match sys.shutdown(5_000) {
                Ok(()) => {
                    let clean =
                        is_vm_cleanly_stopped(vm_id, &meta.runtime_id, &sys, api_opt.as_ref());
                    (Ok(()), if clean { Some(false) } else { None })
                }
                Err(berth_vmhost::hcs_ffi::HcsError::HcsCallFailed {
                    hr: 0x8037_0110, ..
                }) if api_opt
                    .as_ref()
                    .and_then(|api| api.enumerate_compute_systems_strict(3_000).ok())
                    .is_some_and(|systems| is_vm_absent_or_stopped_in_enum(vm_id, &systems)) =>
                {
                    let clean =
                        is_vm_cleanly_stopped(vm_id, &meta.runtime_id, &sys, api_opt.as_ref());
                    (Ok(()), if clean { Some(false) } else { None })
                }
                Err(_) if is_vm_explicitly_terminated(vm_id, &sys, api_opt.as_ref()) => {
                    let clean =
                        is_vm_cleanly_stopped(vm_id, &meta.runtime_id, &sys, api_opt.as_ref());
                    (Ok(()), if clean { Some(false) } else { None })
                }
                Err(_) => (sys.terminate(15_000), Some(true)),
            }
        };
        match res {
            Ok(()) => confirm_vm_stopped_and_remove(
                vm_id,
                &meta.runtime_id,
                owner_sid,
                forced_outcome,
                sys,
                registry,
                warm_store,
                hubs,
                rt,
            ),
            Err(berth_vmhost::hcs_ffi::HcsError::HcsCallFailed {
                hr: 0x8037_0110, ..
            }) if api_opt
                .as_ref()
                .and_then(|api| api.enumerate_compute_systems_strict(3_000).ok())
                .is_some_and(|systems| is_vm_absent_or_stopped_in_enum(vm_id, &systems)) =>
            {
                let eff_forced = if forced_outcome == Some(true) {
                    Some(true)
                } else {
                    None
                };
                confirm_vm_stopped_and_remove(
                    vm_id,
                    &meta.runtime_id,
                    owner_sid,
                    eff_forced,
                    sys,
                    registry,
                    warm_store,
                    hubs,
                    rt,
                )
            }
            Err(_) if is_vm_explicitly_terminated(vm_id, &sys, api_opt.as_ref()) => {
                let eff_forced = if forced_outcome == Some(true) {
                    Some(true)
                } else {
                    None
                };
                confirm_vm_stopped_and_remove(
                    vm_id,
                    &meta.runtime_id,
                    owner_sid,
                    eff_forced,
                    sys,
                    registry,
                    warm_store,
                    hubs,
                    rt,
                )
            }
            Err(err) => ControlResponse::Error {
                message: err.to_string(),
            },
        }
    }
}

fn init_logging(log_file: Option<&std::path::Path>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if let Some(path) = log_file {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = tracing_subscriber::fmt()
                .with_writer(std::sync::Mutex::new(file))
                .with_ansi(false)
                .with_env_filter(filter)
                .try_init();
            return;
        }
    }
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(filter)
        .try_init();
}

fn main() -> Result<()> {
    let cmd = parse_args(std::env::args().skip(1))?;
    let log_file = match &cmd {
        Command::Serve { log_file, .. } => log_file.as_deref(),
        _ => None,
    };
    init_logging(log_file);

    match cmd {
        Command::Help => {
            print_usage();
            Ok(())
        }
        Command::Version => {
            println!("berth-vmhost {}", env!("CARGO_PKG_VERSION"));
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
            warm_registry,
            log_file: _,
            no_prewarm,
            max_prewarm,
        } => server_win::run_serve(
            pipe,
            owner_sid,
            auth_key_file,
            warm_registry,
            no_prewarm,
            max_prewarm,
        ),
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
                "--warm-registry",
                r"C:\Temp\warm-vms.json",
                "--log-file",
                r"C:\Temp\vmhost.log",
                "--no-prewarm",
                "--max-prewarm",
                "2",
            ])
            .unwrap(),
            Command::Serve {
                pipe: None,
                owner_sid: Some("S-1-5-21-1-2-3-1001".into()),
                auth_key_file: Some(PathBuf::from(r"C:\Temp\auth.key")),
                warm_registry: Some(PathBuf::from(r"C:\Temp\warm-vms.json")),
                log_file: Some(PathBuf::from(r"C:\Temp\vmhost.log")),
                no_prewarm: true,
                max_prewarm: 2,
            }
        );
        assert_eq!(parse_args(["--version"]).unwrap(), Command::Version);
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
