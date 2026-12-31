//! macOS Apple Silicon (`aarch64-apple-darwin`) Virtualization.framework backend
//! (`AppleVzBackend`).
//!
//! Invokes the upgraded `berth-vz` helper with:
//! - 3-layer block layout: Layer 1 RO EROFS (`base`), Layer 2 RO EROFS (`agents`),
//!   optional separate verity sidecars (RO), and Layer 3 RW sparse `home.img`.
//! - `VZVirtioSocket` multiplexed byte transport bridged to a private host UDS.
//! - **ZERO VirtioFS shares** (zero host filesystem exposure!).
//! - **ZERO `virtio-net` NICs** (hardware-enforced network absence!).

use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::vm::backend::{
    AccountVmSpec, HostVmCapabilities, MemoryPolicy, ShutdownOutcome, VmBackend, VmError, VmHandle,
    build_verity_kernel_cmdline,
};
use crate::vm::transport::GuestTransport;

const BACKEND_NAME: &str = "apple-vz";
#[cfg(unix)]
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const MAX_CONTROL_RESPONSE_BYTES: usize = 16 * 1024;

/// Configuration for [`AppleVzBackend`].
#[derive(Debug, Clone)]
pub struct AppleVzConfig {
    pub helper_path: Option<PathBuf>,
    pub startup_timeout: Duration,
}

impl Default for AppleVzConfig {
    fn default() -> Self {
        Self {
            helper_path: None,
            startup_timeout: Duration::from_secs(10),
        }
    }
}

/// Block device attachment passed to the upgraded `berth-vz` helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleVzBlockDevice {
    pub tag: String,
    pub path: PathBuf,
    pub read_only: bool,
}

/// Complete launch specification written as JSON for `berth-vz --vm-spec <path>`.
///
/// Explicitly guarantees:
/// - `virtiofs_enabled == false` (ZERO VirtioFS host mounts),
/// - `virtio_net_enabled == false` (ZERO network devices),
/// - 3-layer EROFS + RW `home.img` block layout + `VZVirtioSocket` transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleVzLaunchSpec {
    pub schema_version: u32,
    pub vm_id: String,
    pub generation_id: String,
    pub kernel_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<PathBuf>,
    pub kernel_cmdline: String,
    pub vcpu_count: u32,
    pub memory_mib: u64,
    pub balloon_enabled: bool,
    pub block_devices: Vec<AppleVzBlockDevice>,
    pub vsock_port: u32,
    pub vsock_uds_path: PathBuf,
    pub control_uds_path: PathBuf,
    pub virtiofs_enabled: bool,
    pub virtio_net_enabled: bool,
}

/// JSON request payload sent over `control_uds_path` (`vz-ctl.sock`) to
/// `berth-vz`'s `MemoryControlServer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleVzMemoryControlRequest {
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_memory_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reclaim_target_mib: Option<u64>,
}

impl AppleVzMemoryControlRequest {
    /// Converts a validated [`MemoryPolicy`] into the JSON command understood
    /// by `berth-vz`'s `MemoryControlServer`.
    pub fn from_policy(policy: &MemoryPolicy) -> Self {
        if let Some(reclaim_mib) = policy.reclaim_target_mib {
            Self {
                op: "configure_memory".to_string(),
                target_memory_mib: None,
                reclaim_target_mib: Some(reclaim_mib),
            }
        } else {
            Self {
                op: "configure_memory".to_string(),
                target_memory_mib: Some(policy.initial_mib),
                reclaim_target_mib: None,
            }
        }
    }
}

/// JSON acknowledgment returned by `berth-vz`'s `MemoryControlServer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleVzMemoryControlResponse {
    pub ok: bool,
    #[serde(default)]
    pub target_memory_bytes: Option<u64>,
    #[serde(default)]
    pub configured_memory_bytes: Option<u64>,
    #[serde(default)]
    pub balloon_enabled: bool,
    #[serde(default)]
    pub error: Option<String>,
}

/// Builds a validated [`AppleVzLaunchSpec`] enforcing 3-layer EROFS + zero VirtioFS/NIC.
pub fn build_apple_vz_spec(spec: &AccountVmSpec) -> Result<AppleVzLaunchSpec, VmError> {
    spec.validate()?;

    let mut block_devices = vec![
        AppleVzBlockDevice {
            tag: "layer1_base".to_string(),
            path: spec.layers.base_layer_path.clone(),
            read_only: !spec.layers.base_writable,
        },
        AppleVzBlockDevice {
            tag: "layer2_agents".to_string(),
            path: spec.layers.agents_layer_path.clone(),
            read_only: true,
        },
        AppleVzBlockDevice {
            tag: "layer3_home".to_string(),
            path: spec.layers.home_disk_path.clone(),
            read_only: false,
        },
    ];
    if let Some(ref verity) = spec.layers.base_verity_path {
        block_devices.push(AppleVzBlockDevice {
            tag: "layer1_base_verity".to_string(),
            path: verity.clone(),
            read_only: true,
        });
    }
    if let Some(ref verity) = spec.layers.agents_verity_path {
        block_devices.push(AppleVzBlockDevice {
            tag: "layer2_agents_verity".to_string(),
            path: verity.clone(),
            read_only: true,
        });
    }

    let default_cmdline = match (
        spec.layers.effective_base_fs_format(),
        spec.layers.base_writable,
    ) {
        ("ext4", true) => "console=hvc0 quiet root=/dev/vda rootfstype=ext4 rw",
        ("ext4", false) => "console=hvc0 quiet root=/dev/vda rootfstype=ext4 ro",
        _ => "console=hvc0 quiet root=/dev/vda rootfstype=erofs ro init=/sbin/init",
    };
    let kernel_cmdline = build_verity_kernel_cmdline(&spec.layers, default_cmdline);

    let default_vsock = spec
        .runtime_dir
        .join(format!("{}-vz-vsock.sock", spec.vm_id));
    let vsock_uds_path = if default_vsock.to_string_lossy().len() <= 85 {
        default_vsock
    } else {
        spec.runtime_dir.join("vsock.sock")
    };
    let control_uds_path = spec.runtime_dir.join("vz-ctl.sock");

    Ok(AppleVzLaunchSpec {
        schema_version: 2,
        vm_id: spec.vm_id.clone(),
        generation_id: spec.generation_id.clone(),
        kernel_path: spec.layers.kernel_path.clone(),
        initrd_path: spec.layers.initrd_path.clone(),
        kernel_cmdline,
        vcpu_count: spec.memory.vcpu_count,
        memory_mib: spec.memory.initial_mib,
        balloon_enabled: spec.memory.balloon_enabled,
        block_devices,
        vsock_port: spec.vsock_port,
        vsock_uds_path,
        control_uds_path,
        virtiofs_enabled: false,
        virtio_net_enabled: false,
    })
}

struct ManagedAppleVzVm {
    handle: VmHandle,
    spec_file: PathBuf,
    vsock_uds_path: PathBuf,
    control_uds_path: PathBuf,
    child: Option<Child>,
}

/// Apple Silicon `Virtualization.framework` Micro-VM backend.
pub struct AppleVzBackend {
    config: AppleVzConfig,
    vms: Mutex<HashMap<String, ManagedAppleVzVm>>,
}

impl AppleVzBackend {
    pub fn new(config: AppleVzConfig) -> Self {
        Self {
            config,
            vms: Mutex::new(HashMap::new()),
        }
    }

    fn is_executable_file(path: &std::path::Path) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            (meta.permissions().mode() & 0o111) != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    fn resolve_helper(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.config.helper_path {
            return Self::is_executable_file(p).then(|| p.clone());
        }
        if let Ok(found) = which::which("berth-vz") {
            return Some(found);
        }
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join("berth-vz"));
        }
        candidates.push(PathBuf::from("/usr/local/bin/berth-vz"));
        candidates.push(PathBuf::from("/opt/homebrew/bin/berth-vz"));
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join(".local/bin/berth-vz"));
            candidates.push(home.join(".local/state/berth/vm/berth-vz"));
        }
        candidates.into_iter().find(|p| Self::is_executable_file(p))
    }

    /// Sends a newline-delimited JSON memory-control request over `control_uds_path`
    /// (`vz-ctl.sock`) and requires an explicit `{"ok":true}` JSON acknowledgment.
    #[cfg(unix)]
    pub fn send_memory_control_request(
        control_uds_path: &Path,
        request: &AppleVzMemoryControlRequest,
    ) -> Result<AppleVzMemoryControlResponse, VmError> {
        use std::os::unix::net::UnixStream as StdUnixStream;

        let mut stream = StdUnixStream::connect(control_uds_path).map_err(|e| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "connect berth-vz control socket {} failed (socket not ready or VM unavailable): {e}",
                control_uds_path.display()
            ),
        })?;
        stream.set_read_timeout(Some(CONTROL_IO_TIMEOUT)).ok();
        stream.set_write_timeout(Some(CONTROL_IO_TIMEOUT)).ok();

        let mut payload =
            serde_json::to_vec(request).map_err(|e| VmError::InvalidConfig(e.to_string()))?;
        payload.push(b'\n');
        stream.write_all(&payload).map_err(|e| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "write berth-vz control socket {} failed: {e}",
                control_uds_path.display()
            ),
        })?;
        stream.flush().map_err(|e| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "flush berth-vz control socket {} failed: {e}",
                control_uds_path.display()
            ),
        })?;

        let mut reader = BufReader::new(stream);
        let mut response_line = Vec::new();
        loop {
            let available = reader.fill_buf().map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "read berth-vz control socket {} failed: {e}",
                    control_uds_path.display()
                ),
            })?;
            if available.is_empty() {
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if response_line.len() + take > MAX_CONTROL_RESPONSE_BYTES {
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: format!(
                            "berth-vz control socket {} response exceeded {MAX_CONTROL_RESPONSE_BYTES} bytes",
                            control_uds_path.display()
                        ),
                    });
                }
                response_line.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let take = available.len();
            if response_line.len() + take > MAX_CONTROL_RESPONSE_BYTES {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "berth-vz control socket {} response exceeded {MAX_CONTROL_RESPONSE_BYTES} bytes",
                        control_uds_path.display()
                    ),
                });
            }
            response_line.extend_from_slice(available);
            reader.consume(take);
        }

        if response_line.is_empty() {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "berth-vz control socket {} closed without JSON acknowledgment",
                    control_uds_path.display()
                ),
            });
        }

        let response: AppleVzMemoryControlResponse = serde_json::from_slice(&response_line)
            .map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "invalid JSON acknowledgment from berth-vz control socket {}: {e}",
                    control_uds_path.display()
                ),
            })?;

        if !response.ok {
            let detail = response
                .error
                .as_deref()
                .unwrap_or("request rejected without error detail");
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("berth-vz control socket rejected configure_memory: {detail}"),
            });
        }

        Ok(response)
    }

    /// Opens a `GuestTransport` directly against `handle.control_endpoint` (`vsock.sock`).
    pub fn open_transport_uds(handle: &VmHandle) -> Result<GuestTransport, VmError> {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream as StdUnixStream;

            if tokio::runtime::Handle::try_current().is_err() {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: "tokio runtime is required to open GuestTransport".into(),
                });
            }
            let path = PathBuf::from(&handle.control_endpoint);
            let std_stream = StdUnixStream::connect(&path).map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("connect berth-vz vsock UDS {}: {e}", path.display()),
            })?;
            std_stream.set_nonblocking(true)?;
            let tokio_stream = tokio::net::UnixStream::from_std(std_stream)?;
            Ok(GuestTransport::new(berth_protocol::StreamMux::new_client(
                tokio_stream,
            )))
        }
        #[cfg(not(unix))]
        {
            let _ = handle;
            Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "AppleVzBackend is only supported on Apple Silicon macOS".into(),
            })
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_test_vm(
        &self,
        handle: VmHandle,
        spec_file: PathBuf,
        vsock_uds_path: PathBuf,
        control_uds_path: PathBuf,
    ) {
        self.vms.lock().expect("apple-vz vms lock poisoned").insert(
            handle.vm_id.clone(),
            ManagedAppleVzVm {
                handle,
                spec_file,
                vsock_uds_path,
                control_uds_path,
                child: None,
            },
        );
    }
}

impl VmBackend for AppleVzBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn is_vm_alive(&self, handle: &VmHandle) -> Option<bool> {
        let mut guard = self.vms.lock().expect("apple-vz vms lock poisoned");
        let Some(entry) = guard.get_mut(&handle.vm_id) else {
            return Some(false);
        };
        if let Some(ref mut child) = entry.child {
            match child.try_wait() {
                Ok(None) => Some(true),
                Ok(Some(_)) => {
                    guard.remove(&handle.vm_id);
                    Some(false)
                }
                // Fail closed: indeterminate `try_wait` error must NOT be treated as exit.
                Err(_) => Some(true),
            }
        } else {
            Some(entry.vsock_uds_path.exists() && entry.control_uds_path.exists())
        }
    }

    fn probe_host(&self) -> HostVmCapabilities {
        let supported_arch = cfg!(all(target_os = "macos", target_arch = "aarch64"));
        if !supported_arch {
            return HostVmCapabilities {
                backend_name: BACKEND_NAME,
                available: false,
                platform: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                kvm_available: false,
                hcs_available: false,
                apple_vz_available: false,
                is_wsl2: false,
                details: vec![
                    "AppleVzBackend requires Apple Silicon macOS (aarch64-apple-darwin)".into(),
                ],
                remediation: Some(
                    "Use FirecrackerBackend on Linux or HcsBackend on Windows/WSL2.".into(),
                ),
            };
        }

        let helper = self.resolve_helper();
        let helper_ok = helper.is_some();
        let mut details = vec!["Apple Silicon Virtualization.framework supported".into()];
        let remediation = if let Some(ref p) = helper {
            details.push(format!("berth-vz helper found: {}", p.display()));
            None
        } else {
            let msg = "berth-vz helper binary not found (run `bh vm init`)".to_string();
            details.push(msg.clone());
            Some(msg)
        };

        HostVmCapabilities {
            backend_name: BACKEND_NAME,
            available: helper_ok,
            platform: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kvm_available: false,
            hcs_available: false,
            apple_vz_available: helper_ok,
            is_wsl2: false,
            details,
            remediation,
        }
    }

    fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
        let caps = self.probe_host();
        if !caps.available {
            return Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: caps
                    .remediation
                    .unwrap_or_else(|| "Apple Virtualization.framework unavailable".into()),
            });
        }

        let vz_spec = build_apple_vz_spec(spec)?;
        {
            let mut guard = self.vms.lock().expect("apple-vz vms lock poisoned");
            if let Some(existing) = guard.get_mut(&spec.vm_id) {
                let still_alive = existing
                    .child
                    .as_mut()
                    .is_none_or(|c| matches!(c.try_wait(), Ok(None)));
                if still_alive
                    && existing.vsock_uds_path.exists()
                    && existing.control_uds_path.exists()
                {
                    return Ok(existing.handle.clone());
                }
                guard.remove(&spec.vm_id);
            }
        }

        fs::create_dir_all(&spec.runtime_dir)?;
        // Never unlink control/vsock sockets actively served by a surviving `berth-vz` process!
        #[cfg(unix)]
        if (vz_spec.control_uds_path.exists()
            && std::os::unix::net::UnixStream::connect(&vz_spec.control_uds_path).is_ok())
            || (vz_spec.vsock_uds_path.exists()
                && std::os::unix::net::UnixStream::connect(&vz_spec.vsock_uds_path).is_ok())
        {
            return Err(VmError::LockConflict(format!(
                "berth-vz socket under '{}' is already served by a live process; stop the surviving VM before starting '{}'",
                spec.runtime_dir.display(),
                spec.vm_id
            )));
        }
        let spec_file = spec
            .runtime_dir
            .join(format!("{}-vz-spec.json", spec.vm_id));
        let spec_json = serde_json::to_vec_pretty(&vz_spec)
            .map_err(|e| VmError::InvalidConfig(e.to_string()))?;
        fs::write(&spec_file, spec_json)?;
        let _ = fs::remove_file(&vz_spec.vsock_uds_path);
        let _ = fs::remove_file(&vz_spec.control_uds_path);

        let helper = self
            .resolve_helper()
            .ok_or_else(|| VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "berth-vz helper binary not found".into(),
            })?;

        let console_log_path = spec.runtime_dir.join("console.log");
        let stderr_log_path = spec.runtime_dir.join("helper.stderr.log");
        let (stderr_stdio, stderr_capture_err): (Stdio, Option<String>) = {
            let mut opts = fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&stderr_log_path) {
                Ok(f) => (Stdio::from(f), None),
                Err(err) => (
                    Stdio::null(),
                    Some(format!("stderr capture unavailable: {err}")),
                ),
            }
        };

        let mut child = Command::new(&helper)
            .arg("--vm-spec")
            .arg(&spec_file)
            .arg("--control-sock")
            .arg(&vz_spec.control_uds_path)
            .arg("--console-log")
            .arg(&console_log_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_stdio)
            .spawn()
            .map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("spawn {}: {e}", helper.display()),
            })?;

        let read_stderr_tail = |path: &PathBuf| -> String {
            if let Some(ref cap_err) = stderr_capture_err {
                return cap_err.clone();
            }
            let Ok(bytes) = fs::read(path) else {
                return String::new();
            };
            let tail = if bytes.len() > 2048 {
                &bytes[bytes.len() - 2048..]
            } else {
                &bytes[..]
            };
            String::from_utf8_lossy(tail).trim().to_string()
        };

        let deadline = Instant::now() + self.config.startup_timeout;
        while !vz_spec.vsock_uds_path.exists() || !vz_spec.control_uds_path.exists() {
            if let Ok(Some(status)) = child.try_wait() {
                let err_tail = read_stderr_tail(&stderr_log_path);
                let suffix = if err_tail.is_empty() {
                    String::new()
                } else {
                    format!(": {err_tail}")
                };
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "berth-vz exited before opening vsock/control sockets: {status}{suffix}"
                    ),
                });
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let err_tail = read_stderr_tail(&stderr_log_path);
                let suffix = if err_tail.is_empty() {
                    String::new()
                } else {
                    format!(" (stderr: {err_tail})")
                };
                return Err(VmError::Timeout(format!(
                    "timed out waiting for berth-vz sockets ({}, {}){suffix}",
                    vz_spec.vsock_uds_path.display(),
                    vz_spec.control_uds_path.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let pid = child.id();
        let runtime_id = format!("vz-pid-{pid}-{}", uuid::Uuid::new_v4().simple());
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            account_key: spec.account_key.clone(),
            backend_name: BACKEND_NAME.to_string(),
            generation_id: spec.generation_id.clone(),
            runtime_id,
            control_endpoint: vz_spec.vsock_uds_path.to_string_lossy().into_owned(),
            vsock_cid: None,
            vsock_port: spec.vsock_port,
            pid: Some(pid),
            created_at_unix: Utc::now().timestamp(),
        };

        self.vms.lock().expect("apple-vz vms lock poisoned").insert(
            spec.vm_id.clone(),
            ManagedAppleVzVm {
                handle: handle.clone(),
                spec_file,
                vsock_uds_path: vz_spec.vsock_uds_path,
                control_uds_path: vz_spec.control_uds_path,
                child: Some(child),
            },
        );
        Ok(handle)
    }

    fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
        Self::open_transport_uds(handle)
    }

    fn configure_memory(&self, handle: &VmHandle, policy: &MemoryPolicy) -> Result<(), VmError> {
        policy.validate()?;
        let control_uds_path = {
            let guard = self.vms.lock().expect("apple-vz vms lock poisoned");
            guard
                .get(&handle.vm_id)
                .map(|m| m.control_uds_path.clone())
                .ok_or_else(|| VmError::VmNotFound {
                    vm_id: handle.vm_id.clone(),
                })?
        };
        #[cfg(unix)]
        {
            let request = AppleVzMemoryControlRequest::from_policy(policy);
            Self::send_memory_control_request(&control_uds_path, &request)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = control_uds_path;
            Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "AppleVzBackend is only supported on Apple Silicon macOS".into(),
            })
        }
    }

    fn shutdown_graceful(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
    ) -> Result<(), VmError> {
        self.shutdown_graceful_outcome_for_owner(handle, fstrim, grace, None)
            .map(|_| ())
    }

    fn shutdown_graceful_outcome_for_owner(
        &self,
        handle: &VmHandle,
        _fstrim: bool,
        grace: Duration,
        _session_owner_token: Option<&str>,
    ) -> Result<ShutdownOutcome, VmError> {
        // Keep entry in `self.vms` until `child.wait()` confirms exit so
        // concurrent `is_vm_alive` probes never report death prematurely.
        let extracted = {
            let mut guard = self.vms.lock().expect("apple-vz vms lock poisoned");
            if let Some(m) = guard.get(&handle.vm_id)
                && !handle.runtime_id.trim().is_empty()
                && m.handle.runtime_id != handle.runtime_id
            {
                return Err(VmError::LockConflict(format!(
                    "VM '{}' runtime_id mismatch (expected '{}', live '{}'); refusing to stop replacement VM",
                    handle.vm_id, handle.runtime_id, m.handle.runtime_id
                )));
            }
            guard.get_mut(&handle.vm_id).map(|m| {
                (
                    m.child.take(),
                    m.vsock_uds_path.clone(),
                    m.control_uds_path.clone(),
                    m.spec_file.clone(),
                )
            })
        };
        // Fail-closed default: ONLY report `Graceful` when we actually owned
        // the `berth-vz` helper process and observed a clean zero exit status
        // (`status.success()`, NOT exit 143 from internal `vm.stop()` escalation!).
        let mut outcome = ShutdownOutcome::Forced;
        if let Some((mut child_opt, vsock_uds_path, control_uds_path, spec_file)) = extracted {
            if let Some(mut child) = child_opt.take() {
                #[cfg(unix)]
                {
                    let pid = child.id() as i32;
                    let _ = nix::sys::signal::kill(
                        nix::unistd::Pid::from_raw(pid),
                        nix::sys::signal::Signal::SIGTERM,
                    );
                }
                let mut exited = false;
                let deadline = Instant::now() + grace;
                while Instant::now() < deadline {
                    if let Ok(Some(status)) = child.try_wait() {
                        exited = true;
                        if status.success() {
                            outcome = ShutdownOutcome::Graceful;
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                if !exited {
                    outcome = ShutdownOutcome::Forced;
                    if let Err(err) = child.kill()
                        && err.kind() != std::io::ErrorKind::InvalidInput
                    {
                        if let Some(m) = self
                            .vms
                            .lock()
                            .expect("apple-vz vms lock poisoned")
                            .get_mut(&handle.vm_id)
                        {
                            m.child = Some(child);
                        }
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!("failed killing berth-vz child: {err}"),
                        });
                    }
                    if let Err(err) = child.wait() {
                        if let Some(m) = self
                            .vms
                            .lock()
                            .expect("apple-vz vms lock poisoned")
                            .get_mut(&handle.vm_id)
                        {
                            m.child = Some(child);
                        }
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!("failed confirming berth-vz child exit: {err}"),
                        });
                    }
                }
            }
            let _ = fs::remove_file(&vsock_uds_path);
            let _ = fs::remove_file(&control_uds_path);
            let _ = fs::remove_file(&spec_file);
            self.vms
                .lock()
                .expect("apple-vz vms lock poisoned")
                .remove(&handle.vm_id);
        }
        Ok(outcome)
    }

    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
        let extracted = {
            let mut guard = self.vms.lock().expect("apple-vz vms lock poisoned");
            if let Some(m) = guard.get(&handle.vm_id)
                && !handle.runtime_id.trim().is_empty()
                && m.handle.runtime_id != handle.runtime_id
            {
                return Err(VmError::LockConflict(format!(
                    "VM '{}' runtime_id mismatch (expected '{}', live '{}'); refusing to force-kill replacement VM",
                    handle.vm_id, handle.runtime_id, m.handle.runtime_id
                )));
            }
            guard.get_mut(&handle.vm_id).map(|m| {
                (
                    m.child.take(),
                    m.vsock_uds_path.clone(),
                    m.control_uds_path.clone(),
                    m.spec_file.clone(),
                )
            })
        };
        if let Some((mut child_opt, vsock_uds_path, control_uds_path, spec_file)) = extracted {
            if let Some(mut child) = child_opt.take()
                && !matches!(child.try_wait(), Ok(Some(_)))
            {
                if let Err(err) = child.kill()
                    && err.kind() != std::io::ErrorKind::InvalidInput
                {
                    if let Some(m) = self
                        .vms
                        .lock()
                        .expect("apple-vz vms lock poisoned")
                        .get_mut(&handle.vm_id)
                    {
                        m.child = Some(child);
                    }
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: format!("failed force-killing berth-vz child: {err}"),
                    });
                }
                if let Err(err) = child.wait() {
                    if let Some(m) = self
                        .vms
                        .lock()
                        .expect("apple-vz vms lock poisoned")
                        .get_mut(&handle.vm_id)
                    {
                        m.child = Some(child);
                    }
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: format!("failed confirming berth-vz child exit: {err}"),
                    });
                }
            }
            let _ = fs::remove_file(&vsock_uds_path);
            let _ = fs::remove_file(&control_uds_path);
            let _ = fs::remove_file(&spec_file);
            self.vms
                .lock()
                .expect("apple-vz vms lock poisoned")
                .remove(&handle.vm_id);
        }
        Ok(())
    }
}
