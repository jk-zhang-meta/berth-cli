//! Full in-memory [`VmBackend`] test double (`FakeVmBackend`).
//!
//! Backs every `open_transport` call with a live `tokio::io::duplex` pair
//! wrapped in [`berth_protocol::StreamMux`], supporting multi-session
//! simulation, guest-side handler attachment, fault injection, memory policy
//! tracking, and idle auto-shutdown (`fstrim`) inspection.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;

use crate::vm::backend::{
    AccountVmSpec, HostVmCapabilities, MemoryPolicy, VmBackend, VmError, VmHandle,
};
use crate::vm::transport::GuestTransport;

const BACKEND_NAME: &str = "fake";

/// Injectable fault toggles for deterministic error/recovery testing.
#[derive(Debug, Clone, Default)]
pub struct FakeFaultConfig {
    pub fail_ensure_vm: Option<String>,
    pub fail_open_transport: Option<String>,
    pub fail_configure_memory: Option<String>,
    pub fail_shutdown_graceful: Option<String>,
    pub fail_force_kill: Option<String>,
    pub ensure_delay: Option<Duration>,
}

/// Recorded shutdown event for test assertions (e.g., verifying `fstrim: true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeShutdownRecord {
    pub vm_id: String,
    pub account_key: String,
    pub fstrim: bool,
    pub grace: Duration,
    pub forced: bool,
}

/// Callback invoked whenever a host opens a new transport to a fake VM.
pub type FakeGuestHook = Arc<dyn Fn(VmHandle, GuestTransport) + Send + Sync>;

struct FakeVmEntry {
    spec: AccountVmSpec,
    handle: VmHandle,
    memory: MemoryPolicy,
    running: bool,
    ensure_count: u64,
    transport_count: u64,
    pending_guest_transports: VecDeque<GuestTransport>,
}

/// In-memory [`VmBackend`] double returning live duplex-backed [`GuestTransport`]s.
pub struct FakeVmBackend {
    next_runtime_seq: AtomicU64,
    duplex_buffer_bytes: usize,
    faults: Mutex<FakeFaultConfig>,
    guest_hook: Mutex<Option<FakeGuestHook>>,
    vms: Mutex<HashMap<String, FakeVmEntry>>,
    shutdown_log: Mutex<Vec<FakeShutdownRecord>>,
}

impl Default for FakeVmBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeVmBackend {
    pub fn new() -> Self {
        Self {
            next_runtime_seq: AtomicU64::new(1),
            duplex_buffer_bytes: 256 * 1024,
            faults: Mutex::new(FakeFaultConfig::default()),
            guest_hook: Mutex::new(None),
            vms: Mutex::new(HashMap::new()),
            shutdown_log: Mutex::new(Vec::new()),
        }
    }

    /// Configures fault injection toggles for subsequent calls.
    pub fn set_faults(&self, faults: FakeFaultConfig) {
        *self.faults.lock().expect("fake faults lock poisoned") = faults;
    }

    /// Installs a callback invoked with the guest-side [`GuestTransport`] on
    /// every [`open_transport`](VmBackend::open_transport) call.
    pub fn set_guest_hook(&self, hook: FakeGuestHook) {
        *self.guest_hook.lock().expect("fake hook lock poisoned") = Some(hook);
    }

    /// Pops the oldest unconsumed guest-side [`GuestTransport`] created for `vm_id`.
    pub fn take_guest_transport(&self, vm_id: &str) -> Option<GuestTransport> {
        let mut vms = self.vms.lock().expect("fake vms lock poisoned");
        vms.get_mut(vm_id)?.pending_guest_transports.pop_front()
    }

    /// Returns how many times `ensure_vm` was invoked for `vm_id`.
    pub fn ensure_count(&self, vm_id: &str) -> u64 {
        self.vms
            .lock()
            .expect("fake vms lock poisoned")
            .get(vm_id)
            .map_or(0, |e| e.ensure_count)
    }

    /// Returns how many times `open_transport` succeeded for `vm_id`.
    pub fn transport_count(&self, vm_id: &str) -> u64 {
        self.vms
            .lock()
            .expect("fake vms lock poisoned")
            .get(vm_id)
            .map_or(0, |e| e.transport_count)
    }

    /// Returns whether `vm_id` is currently marked running.
    pub fn is_running(&self, vm_id: &str) -> bool {
        self.vms
            .lock()
            .expect("fake vms lock poisoned")
            .get(vm_id)
            .is_some_and(|e| e.running)
    }

    /// Returns the most recently configured [`MemoryPolicy`] for `vm_id`.
    pub fn memory_policy(&self, vm_id: &str) -> Option<MemoryPolicy> {
        self.vms
            .lock()
            .expect("fake vms lock poisoned")
            .get(vm_id)
            .map(|e| e.memory.clone())
    }

    /// Returns a snapshot of all recorded graceful and forced shutdowns.
    pub fn shutdown_records(&self) -> Vec<FakeShutdownRecord> {
        self.shutdown_log
            .lock()
            .expect("fake shutdown_log lock poisoned")
            .clone()
    }

    /// Returns the [`AccountVmSpec`] stored for `vm_id`.
    pub fn stored_spec(&self, vm_id: &str) -> Option<AccountVmSpec> {
        self.vms
            .lock()
            .expect("fake vms lock poisoned")
            .get(vm_id)
            .map(|e| e.spec.clone())
    }
}

impl VmBackend for FakeVmBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn probe_host(&self) -> HostVmCapabilities {
        HostVmCapabilities {
            backend_name: BACKEND_NAME,
            available: true,
            platform: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kvm_available: true,
            hcs_available: true,
            apple_vz_available: true,
            is_wsl2: false,
            details: vec!["in-memory FakeVmBackend ready".into()],
            remediation: None,
        }
    }

    fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
        spec.validate()?;
        let (delay, fault) = {
            let f = self.faults.lock().expect("fake faults lock poisoned");
            (f.ensure_delay, f.fail_ensure_vm.clone())
        };
        if let Some(d) = delay {
            std::thread::sleep(d);
        }
        if let Some(msg) = fault {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: msg,
            });
        }

        let mut vms = self.vms.lock().expect("fake vms lock poisoned");
        if let Some(existing) = vms.get_mut(&spec.vm_id)
            && existing.running
        {
            existing.ensure_count += 1;
            return Ok(existing.handle.clone());
        }

        let seq = self.next_runtime_seq.fetch_add(1, Ordering::Relaxed);
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            account_key: spec.account_key.clone(),
            backend_name: BACKEND_NAME.to_string(),
            generation_id: spec.generation_id.clone(),
            runtime_id: format!("fake-rt-{seq}"),
            control_endpoint: format!("memory://{}", spec.vm_id),
            vsock_cid: Some(spec.vsock_cid.unwrap_or(3)),
            vsock_port: spec.vsock_port,
            pid: Some(10_000 + seq as u32),
            created_at_unix: Utc::now().timestamp(),
        };

        let prev_ensure = vms.get(&spec.vm_id).map_or(0, |e| e.ensure_count);
        vms.insert(
            spec.vm_id.clone(),
            FakeVmEntry {
                spec: spec.clone(),
                handle: handle.clone(),
                memory: spec.memory.clone(),
                running: true,
                ensure_count: prev_ensure + 1,
                transport_count: 0,
                pending_guest_transports: VecDeque::new(),
            },
        );
        Ok(handle)
    }

    fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
        if let Some(msg) = self
            .faults
            .lock()
            .expect("fake faults lock poisoned")
            .fail_open_transport
            .clone()
        {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: msg,
            });
        }

        let (host_transport, guest_transport) =
            GuestTransport::duplex_pair(self.duplex_buffer_bytes)?;

        let hook = self
            .guest_hook
            .lock()
            .expect("fake hook lock poisoned")
            .clone();

        {
            let mut vms = self.vms.lock().expect("fake vms lock poisoned");
            let entry = vms
                .get_mut(&handle.vm_id)
                .ok_or_else(|| VmError::VmNotFound {
                    vm_id: handle.vm_id.clone(),
                })?;
            if !entry.running {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!("fake VM '{}' is not running", handle.vm_id),
                });
            }
            entry.transport_count += 1;
            if hook.is_none() {
                entry.pending_guest_transports.push_back(guest_transport);
                return Ok(host_transport);
            }
        }

        if let Some(cb) = hook {
            cb(handle.clone(), guest_transport);
        }
        Ok(host_transport)
    }

    fn configure_memory(&self, handle: &VmHandle, policy: &MemoryPolicy) -> Result<(), VmError> {
        policy.validate()?;
        if let Some(msg) = self
            .faults
            .lock()
            .expect("fake faults lock poisoned")
            .fail_configure_memory
            .clone()
        {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: msg,
            });
        }
        let mut vms = self.vms.lock().expect("fake vms lock poisoned");
        let entry = vms
            .get_mut(&handle.vm_id)
            .ok_or_else(|| VmError::VmNotFound {
                vm_id: handle.vm_id.clone(),
            })?;
        if !entry.running {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("fake VM '{}' is not running", handle.vm_id),
            });
        }
        entry.memory = policy.clone();
        Ok(())
    }

    fn shutdown_graceful(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
    ) -> Result<(), VmError> {
        if let Some(msg) = self
            .faults
            .lock()
            .expect("fake faults lock poisoned")
            .fail_shutdown_graceful
            .clone()
        {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: msg,
            });
        }
        let mut vms = self.vms.lock().expect("fake vms lock poisoned");
        if let Some(entry) = vms.get_mut(&handle.vm_id) {
            entry.running = false;
            entry.pending_guest_transports.clear();
        }
        self.shutdown_log
            .lock()
            .expect("fake shutdown_log lock poisoned")
            .push(FakeShutdownRecord {
                vm_id: handle.vm_id.clone(),
                account_key: handle.account_key.clone(),
                fstrim,
                grace,
                forced: false,
            });
        Ok(())
    }

    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
        if let Some(msg) = self
            .faults
            .lock()
            .expect("fake faults lock poisoned")
            .fail_force_kill
            .clone()
        {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: msg,
            });
        }
        let mut vms = self.vms.lock().expect("fake vms lock poisoned");
        if let Some(entry) = vms.get_mut(&handle.vm_id) {
            entry.running = false;
            entry.pending_guest_transports.clear();
        }
        self.shutdown_log
            .lock()
            .expect("fake shutdown_log lock poisoned")
            .push(FakeShutdownRecord {
                vm_id: handle.vm_id.clone(),
                account_key: handle.account_key.clone(),
                fstrim: false,
                grace: Duration::ZERO,
                forced: true,
            });
        Ok(())
    }
}
