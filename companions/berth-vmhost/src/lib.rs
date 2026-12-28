//! Library surface for `berth-vmhost`: HCS Schema v2 builder/FFI, Hyper-V Socket
//! (`AF_HYPERV`) GUID helpers, hardened Windows Named Pipe ACL/handshake, sparse
//! VHDX validation, and self-contained control framing.

pub mod hcs_ffi;
pub mod hvsocket;
pub mod pipe_acl;
pub mod vhdx;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hcs_ffi::{HcsComputeSystemInfo, HcsProbeReport, LinuxKernelDirectVmSpec};
use crate::hvsocket::{hv_service_guid_string, parse_guid};

/// Maximum JSON control frame size (1 MiB) to bound memory allocation on untrusted frames.
pub const MAX_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// Protocol feature capabilities advertised in `ControlResponse::Pong.features`.
pub const VMHOST_PROTOCOL_FEATURES: &[&str] =
    &["warm_vm_v1", "recycle_idle_v1", "prewarm_registry_v1"];

/// Schema version of the persisted `warm-vms.json` pre-warm registry.
pub const WARM_REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of persisted warm VMs automatically pre-warmed on daemon startup.
pub const DEFAULT_MAX_PREWARM_VMS: usize = 4;

/// Returns the current Unix timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Self-contained Named Pipe control requests handled by `berth-vmhost --serve`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Probe,
    Ping {
        #[serde(default)]
        nonce: String,
    },
    EnsureVm {
        vm_id: String,
        spec: Box<LinuxKernelDirectVmSpec>,
        #[serde(default)]
        recycle_if_idle: bool,
        #[serde(default)]
        persist_warm: bool,
    },
    OpenHvSocket {
        vm_id: String,
        port: u32,
    },
    ShutdownVm {
        vm_id: String,
        #[serde(default)]
        force: bool,
        /// When `true`, refuses with an error if the VM is currently Running
        /// (used to cancel `Persisted` entries without racing a concurrent pre-warm).
        #[serde(default)]
        persisted_only: bool,
    },
    ListVms,
    /// Atomically quiesces new VM admissions (for non-forced service uninstall)
    /// and verifies zero active sessions / running VMs, or resumes admissions
    /// (`enable: false`) if uninstall rolls back.
    Quiesce {
        #[serde(default = "default_true")]
        enable: bool,
    },
}

fn default_true() -> bool {
    true
}

/// Self-contained Named Pipe control responses returned by `berth-vmhost --serve`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Probe {
        report: HcsProbeReport,
    },
    Pong {
        nonce: String,
        owner_sid: String,
        caller_sid: String,
        pipe: String,
        #[serde(default)]
        auth_verified: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    VmReady {
        vm_id: String,
        runtime_id: String,
        state: String,
        allowed_ports: Vec<u32>,
        #[serde(default)]
        reused_warm: bool,
    },
    StreamReady {
        vm_id: String,
        runtime_id: String,
        port: u32,
        service_guid: String,
    },
    VmStopped {
        vm_id: String,
    },
    VmList {
        managed: Vec<ManagedVmMetadata>,
        hcs_systems: Vec<HcsComputeSystemInfo>,
    },
    Ok,
    Error {
        message: String,
    },
}

/// Metadata recorded for each VM managed by this `berth-vmhost` instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedVmMetadata {
    pub vm_id: String,
    pub runtime_id: String,
    pub state: String,
    pub allowed_ports: BTreeSet<u32>,
    #[serde(default)]
    pub spec_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default)]
    pub active_connections: usize,
    #[serde(default)]
    pub last_used_unix: i64,
    #[serde(default)]
    pub prewarmed: bool,
}

/// Result of a live `HcsGetComputeSystemProperties` probe for an existing managed VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveVmCheck {
    Properties(HcsComputeSystemInfo),
    Unavailable(String),
}

/// Reconciliation outcome for `handle_ensure_vm` against live HCS state + spec digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileDecision {
    ReuseRunning {
        runtime_id: String,
        state: String,
        allowed_ports: Vec<u32>,
    },
    Busy {
        message: String,
    },
    SpecMismatch {
        message: String,
    },
    Recreate {
        reason: String,
        terminate_existing: bool,
    },
}

/// Returns true when an HCS compute-system `State` string explicitly denotes a
/// stopped/terminated compute system.
pub fn is_hcs_terminal_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("Stopped")
        || state.eq_ignore_ascii_case("Off")
        || state.eq_ignore_ascii_case("Terminated")
        || state.eq_ignore_ascii_case("Exited")
}

/// Returns true when live `HcsEnumerateComputeSystems` results confirm that
/// no active compute system with `vm_id` remains running (either absent from
/// HCS enumeration — e.g. after guest `LINUX_REBOOT_CMD_POWER_OFF` with
/// `StopOnReset` — or every matching entry is in an explicit terminal state).
pub fn is_vm_absent_or_stopped_in_enum(vm_id: &str, systems: &[HcsComputeSystemInfo]) -> bool {
    for sys in systems {
        if sys.id.eq_ignore_ascii_case(vm_id) && !is_hcs_terminal_state(&sys.state) {
            return false;
        }
    }
    true
}

/// Reconcile cached VM metadata against live HCS properties and the requested
/// normalized VM spec digest. Never trusts stale metadata blindly.
pub fn reconcile_existing_vm(
    existing: &ManagedVmMetadata,
    desired_spec_digest: &str,
    live: LiveVmCheck,
) -> ReconcileDecision {
    reconcile_existing_vm_with_policy(existing, desired_spec_digest, live, 0, false)
}

/// Reconcile cached VM metadata against live HCS properties, desired spec digest,
/// active HvSocket connection count, and idle drift-recycling policy.
///
/// Safety invariants:
/// - A Running VM with `active_connections > 0` is NEVER recycled on drift
///   (`SpecMismatch`) and NEVER double-attached (`Busy`).
/// - A Running VM whose live `RuntimeId` differs from the tracked handle ALWAYS
///   fails closed (`SpecMismatch`).
/// - A Running idle VM (`active_connections == 0`) with a drifted spec digest is
///   cleanly recycled ONLY when `recycle_if_idle == true`.
pub fn reconcile_existing_vm_with_policy(
    existing: &ManagedVmMetadata,
    desired_spec_digest: &str,
    live: LiveVmCheck,
    active_connections: usize,
    recycle_if_idle: bool,
) -> ReconcileDecision {
    // Check active session ownership FIRST before any destructive or property-based
    // reconciliation decision so a transient HCS query hiccup or spec mismatch can
    // never remove/close an actively-used VM handle.
    if active_connections > 0 {
        return ReconcileDecision::Busy {
            message: format!(
                "VM '{}' is busy ({active_connections} active session(s) connected); wait for it to finish or select another account",
                existing.vm_id
            ),
        };
    }

    let props = match live {
        LiveVmCheck::Unavailable(err) => {
            // Preserve the HCS compute-system handle whenever live properties
            // are unavailable (`should_terminate_on_last_handle_closed=true`
            // would otherwise kill a protected VM on transient query errors!).
            // Callers that affirmatively confirmed termination via strict HCS
            // enumeration pass a terminal `LiveVmCheck::Properties` state.
            return ReconcileDecision::SpecMismatch {
                message: format!(
                    "VM '{}' live HCS properties unavailable ({err}); preserving existing handle until termination is affirmatively confirmed",
                    existing.vm_id
                ),
            };
        }
        LiveVmCheck::Properties(p) => p,
    };

    if !props.state.eq_ignore_ascii_case("Running") {
        let is_terminal = props.state.eq_ignore_ascii_case("Stopped")
            || props.state.eq_ignore_ascii_case("Off")
            || props.state.eq_ignore_ascii_case("Terminated")
            || props.state.eq_ignore_ascii_case("Exited")
            || props.state.eq_ignore_ascii_case("Aborted");
        if is_terminal {
            return ReconcileDecision::Recreate {
                reason: format!("live HCS state is '{}' (expected 'Running')", props.state),
                terminate_existing: true,
            };
        }
        return ReconcileDecision::SpecMismatch {
            message: format!(
                "VM '{}' is in non-terminal HCS state '{}' (expected 'Running'); preserving handle until state settles or explicit shutdown",
                existing.vm_id, props.state
            ),
        };
    }

    let expected_rid = match parse_guid(&existing.runtime_id) {
        Ok(id) => id,
        Err(err) => {
            return ReconcileDecision::SpecMismatch {
                message: format!(
                    "VM '{}' stored runtime_id is invalid ({err}); preserving live Running handle until explicit shutdown",
                    existing.vm_id
                ),
            };
        }
    };

    let live_rid = match props.runtime_id.as_deref() {
        Some(raw) => match parse_guid(raw) {
            Ok(id) => id,
            Err(err) => {
                return ReconcileDecision::SpecMismatch {
                    message: format!(
                        "VM '{}' live HCS RuntimeId '{raw}' is invalid ({err}); preserving live Running handle",
                        existing.vm_id
                    ),
                };
            }
        },
        None => {
            return ReconcileDecision::SpecMismatch {
                message: format!(
                    "VM '{}' live HCS properties omitted RuntimeId while Running; preserving live handle",
                    existing.vm_id
                ),
            };
        }
    };

    if live_rid != expected_rid {
        return ReconcileDecision::SpecMismatch {
            message: format!(
                "VM '{}' is Running with unexpected RuntimeId (expected={}, live={}); refusing to reuse externally replaced VM",
                existing.vm_id, expected_rid, live_rid
            ),
        };
    }

    if existing.spec_digest.is_empty() || existing.spec_digest != desired_spec_digest {
        if active_connections == 0 && recycle_if_idle {
            return ReconcileDecision::Recreate {
                reason: format!(
                    "idle warm VM '{}' spec drifted (active='{}', requested='{}'); recycling",
                    existing.vm_id, existing.spec_digest, desired_spec_digest
                ),
                terminate_existing: true,
            };
        }
        return ReconcileDecision::SpecMismatch {
            message: format!(
                "VM '{}' is already Running with mismatched spec digest (active='{}', requested='{}', active_connections={active_connections}); shut down the VM before recreating with a new spec",
                existing.vm_id, existing.spec_digest, desired_spec_digest
            ),
        };
    }

    ReconcileDecision::ReuseRunning {
        runtime_id: live_rid.to_string(),
        state: props.state,
        allowed_ports: existing.allowed_ports.iter().copied().collect(),
    }
}

/// Full-duplex cancellable stream abstraction for bidirectional Named Pipe <-> HvSocket relay.
pub trait RelayEndpoint: Send + Sync + 'static {
    fn read_chunk(&self, buf: &mut [u8], stop: &AtomicBool) -> io::Result<usize>;
    fn write_all(&self, data: &[u8], stop: &AtomicBool) -> io::Result<()>;
    fn cancel(&self);
}

#[cfg(windows)]
impl RelayEndpoint for crate::pipe_acl::OverlappedPipe {
    fn read_chunk(&self, buf: &mut [u8], stop: &AtomicBool) -> io::Result<usize> {
        self.read_chunk_cancellable(buf, Some(stop))
    }

    fn write_all(&self, data: &[u8], stop: &AtomicBool) -> io::Result<()> {
        self.write_all_cancellable(data, Some(stop))
    }

    fn cancel(&self) {
        self.cancel_io();
    }
}

#[cfg(windows)]
impl RelayEndpoint for crate::hvsocket::HvSocketStream {
    fn read_chunk(&self, buf: &mut [u8], stop: &AtomicBool) -> io::Result<usize> {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "AF_HYPERV read cancelled",
            ));
        }
        self.read_chunk(buf)
    }

    fn write_all(&self, data: &[u8], stop: &AtomicBool) -> io::Result<()> {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "AF_HYPERV write cancelled",
            ));
        }
        self.write_all(data)
    }

    fn cancel(&self) {
        self.shutdown_both();
    }
}

/// Coordinate full-duplex relay between two endpoints with lock-free `AtomicBool`
/// stop signaling and bounded, non-blocking teardown (never calling `FlushFileBuffers`).
pub fn relay_bidirectional<A: RelayEndpoint, B: RelayEndpoint>(a: Arc<A>, b: Arc<B>) {
    let stop = Arc::new(AtomicBool::new(false));
    let worker_done = Arc::new(AtomicBool::new(false));

    let a_tx = Arc::clone(&a);
    let b_tx = Arc::clone(&b);
    let stop_tx = Arc::clone(&stop);
    let done_tx = Arc::clone(&worker_done);

    let a_to_b = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while !stop_tx.load(Ordering::Acquire) {
            match a_tx.read_chunk(&mut buf, &stop_tx) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stop_tx.load(Ordering::Acquire) {
                        break;
                    }
                    if b_tx.write_all(&buf[..n], &stop_tx).is_err() {
                        break;
                    }
                }
            }
        }
        stop_tx.store(true, Ordering::SeqCst);
        a_tx.cancel();
        b_tx.cancel();
        done_tx.store(true, Ordering::Release);
    });

    let mut buf = vec![0u8; 65536];
    while !stop.load(Ordering::Acquire) {
        match b.read_chunk(&mut buf, &stop) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                if a.write_all(&buf[..n], &stop).is_err() {
                    break;
                }
            }
        }
    }

    stop.store(true, Ordering::SeqCst);
    a.cancel();
    b.cancel();

    // Short bounded cancel retry loop in case the worker entered blocking I/O
    // right as the first cancel signal ran.
    for _ in 0..40 {
        if worker_done.load(Ordering::Acquire) {
            break;
        }
        a.cancel();
        b.cancel();
        std::thread::sleep(Duration::from_millis(5));
    }

    let _ = a_to_b.join();
}

/// Registry mapping `vm_id` to its Hyper-V `RuntimeId`, allowed vsock ports,
/// normalized spec digest, and (on Windows) live `HCS_SYSTEM` handle.
#[derive(Default)]
pub struct VmRegistry {
    entries: BTreeMap<String, ManagedVmMetadata>,
    #[cfg(windows)]
    handles: BTreeMap<String, Arc<crate::hcs_ffi::HcsComputeSystem>>,
}

impl VmRegistry {
    pub fn register_metadata(&mut self, meta: ManagedVmMetadata) {
        self.entries.insert(meta.vm_id.clone(), meta);
    }

    pub fn lookup_hvsocket_target(&self, vm_id: &str, port: u32) -> Result<(Uuid, String)> {
        let entry = self
            .entries
            .get(vm_id)
            .ok_or_else(|| anyhow::anyhow!("unknown VM '{vm_id}'"))?;
        if !entry.allowed_ports.contains(&port) {
            bail!(
                "vsock port {port} is not declared in VM '{vm_id}' HvSocket ServiceTable allowlist"
            );
        }
        let runtime_id = parse_guid(&entry.runtime_id)
            .map_err(|e| anyhow::anyhow!("invalid stored runtime_id for VM '{vm_id}': {e}"))?;
        Ok((runtime_id, hv_service_guid_string(port)))
    }

    pub fn list_metadata(&self) -> Vec<ManagedVmMetadata> {
        self.entries.values().cloned().collect()
    }

    pub fn get_metadata(&self, vm_id: &str) -> Option<&ManagedVmMetadata> {
        self.entries.get(vm_id)
    }

    pub fn update_live_state(&mut self, vm_id: &str, runtime_id: &str, state: String) {
        if let Some(entry) = self.entries.get_mut(vm_id)
            && entry.runtime_id.eq_ignore_ascii_case(runtime_id)
        {
            entry.state = state;
            entry.last_used_unix = now_unix_secs();
        }
    }

    pub fn active_connections(&self, vm_id: &str) -> usize {
        self.entries
            .get(vm_id)
            .map_or(0, |entry| entry.active_connections)
    }

    /// Atomically validates the HvSocket port allowlist, enforces single-client
    /// vsock exclusivity (`active_connections == 0`), and reserves the active
    /// connection slot for `vm_id`.
    pub fn try_acquire_connection(&mut self, vm_id: &str, port: u32) -> Result<(Uuid, String)> {
        let entry = self
            .entries
            .get_mut(vm_id)
            .ok_or_else(|| anyhow::anyhow!("unknown VM '{vm_id}'"))?;
        if !entry.allowed_ports.contains(&port) {
            bail!(
                "vsock port {port} is not declared in VM '{vm_id}' HvSocket ServiceTable allowlist"
            );
        }
        if entry.active_connections > 0 {
            bail!(
                "VM '{vm_id}' is busy ({} active session(s) connected); wait for it to finish or select another account",
                entry.active_connections
            );
        }
        let runtime_id = parse_guid(&entry.runtime_id)
            .map_err(|e| anyhow::anyhow!("invalid stored runtime_id for VM '{vm_id}': {e}"))?;
        entry.active_connections += 1;
        entry.last_used_unix = now_unix_secs();
        entry.prewarmed = false;
        Ok((runtime_id, hv_service_guid_string(port)))
    }

    /// Releases an active HvSocket connection slot if `runtime_id` still matches.
    pub fn release_connection(&mut self, vm_id: &str, runtime_id: &str) {
        if let Some(entry) = self.entries.get_mut(vm_id)
            && entry.runtime_id.eq_ignore_ascii_case(runtime_id)
        {
            entry.active_connections = entry.active_connections.saturating_sub(1);
            entry.last_used_unix = now_unix_secs();
        }
    }

    pub fn mark_prewarmed(&mut self, vm_id: &str, runtime_id: &str) {
        if let Some(entry) = self.entries.get_mut(vm_id)
            && entry.runtime_id.eq_ignore_ascii_case(runtime_id)
        {
            entry.prewarmed = true;
        }
    }

    #[cfg(windows)]
    pub fn get_entry(
        &self,
        vm_id: &str,
    ) -> Option<(ManagedVmMetadata, Arc<crate::hcs_ffi::HcsComputeSystem>)> {
        let meta = self.entries.get(vm_id)?.clone();
        let handle = Arc::clone(self.handles.get(vm_id)?);
        Some((meta, handle))
    }

    #[cfg(windows)]
    pub fn insert_running(
        &mut self,
        meta: ManagedVmMetadata,
        handle: Arc<crate::hcs_ffi::HcsComputeSystem>,
    ) {
        let id = meta.vm_id.clone();
        self.entries.insert(id.clone(), meta);
        self.handles.insert(id, handle);
    }

    #[cfg(windows)]
    pub fn remove_if_runtime_matches(
        &mut self,
        vm_id: &str,
        runtime_id: &str,
    ) -> Option<Arc<crate::hcs_ffi::HcsComputeSystem>> {
        let matches = self
            .entries
            .get(vm_id)
            .is_some_and(|e| e.runtime_id.eq_ignore_ascii_case(runtime_id));
        if !matches {
            return None;
        }
        self.entries.remove(vm_id);
        self.handles.remove(vm_id)
    }

    #[cfg(windows)]
    pub fn take_handle(&mut self, vm_id: &str) -> Option<Arc<crate::hcs_ffi::HcsComputeSystem>> {
        self.entries.remove(vm_id);
        self.handles.remove(vm_id)
    }
}

/// Persisted specification for one warm account Micro-VM so `berth-vmhost` can
/// automatically pre-warm it after a Windows host reboot or crash recovery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedWarmVmRecord {
    pub vm_id: String,
    pub spec: LinuxKernelDirectVmSpec,
    pub updated_at_unix: i64,
}

/// On-disk JSON registry (`warm-vms.json`) persisted atomically with restricted ACLs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmVmRegistryFile {
    pub schema_version: u32,
    #[serde(default)]
    pub vms: BTreeMap<String, PersistedWarmVmRecord>,
}

impl Default for WarmVmRegistryFile {
    fn default() -> Self {
        Self {
            schema_version: WARM_REGISTRY_SCHEMA_VERSION,
            vms: BTreeMap::new(),
        }
    }
}

impl WarmVmRegistryFile {
    /// Load `warm-vms.json` from disk, returning an empty registry if the file
    /// does not yet exist.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("read warm VM registry '{}'", path.display()));
            }
        };
        let parsed: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse warm VM registry '{}'", path.display()))?;
        if parsed.schema_version != WARM_REGISTRY_SCHEMA_VERSION {
            bail!(
                "unsupported warm VM registry schema_version {} (expected {WARM_REGISTRY_SCHEMA_VERSION})",
                parsed.schema_version
            );
        }
        Ok(parsed)
    }

    /// Record or update a warm VM spec in the registry.
    pub fn upsert(
        &mut self,
        vm_id: impl Into<String>,
        spec: LinuxKernelDirectVmSpec,
        updated_at_unix: i64,
    ) {
        let vm_id = vm_id.into();
        self.vms.insert(
            vm_id.clone(),
            PersistedWarmVmRecord {
                vm_id,
                spec,
                updated_at_unix,
            },
        );
    }

    /// Remove a stopped VM from the warm pre-warm registry.
    pub fn remove(&mut self, vm_id: &str) -> bool {
        self.vms.remove(vm_id).is_some()
    }

    /// Return up to `max_vms` persisted VMs ordered most-recently-used first.
    pub fn ordered_for_prewarm(&self, max_vms: usize) -> Vec<PersistedWarmVmRecord> {
        if max_vms == 0 {
            return Vec::new();
        }
        let mut records: Vec<PersistedWarmVmRecord> = self.vms.values().cloned().collect();
        records.sort_by(|a, b| {
            b.updated_at_unix
                .cmp(&a.updated_at_unix)
                .then_with(|| a.vm_id.cmp(&b.vm_id))
        });
        records.truncate(max_vms);
        records
    }

    /// Persist atomically with strict owner-only ACLs (Windows Protected DACL via
    /// `pipe_acl::write_protected_file_atomic`, or `0600` temp+fsync+rename on Unix).
    pub fn save_atomic(&self, path: &Path, owner_sid: &str) -> Result<()> {
        let mut bytes =
            serde_json::to_vec_pretty(self).context("serialize warm VM registry JSON")?;
        bytes.push(b'\n');

        #[cfg(windows)]
        {
            crate::pipe_acl::write_protected_file_atomic(path, owner_sid, &bytes)
                .with_context(|| format!("atomically write warm registry '{}'", path.display()))?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = owner_sid;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("warm-vms.json");
            let nonce = crate::pipe_acl::encode_hex(&crate::pipe_acl::generate_random_32()[..8]);
            let tmp_path =
                path.with_file_name(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));
            let res = (|| -> io::Result<()> {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = opts.open(&tmp_path)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&tmp_path, path)?;
                Ok(())
            })();
            if let Err(err) = res {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err).with_context(|| {
                    format!("atomically write warm registry '{}'", path.display())
                });
            }
            Ok(())
        }
    }
}

/// Write a 4-byte big-endian length-prefixed JSON control message.
pub fn write_control_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("serialize control message")?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        bail!(
            "control frame exceeds maximum {} bytes (got {})",
            MAX_CONTROL_FRAME_BYTES,
            payload.len()
        );
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a 4-byte big-endian length-prefixed JSON control message.
/// Returns `Ok(None)` on clean EOF before the length header.
pub fn read_control_frame<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        bail!("invalid control frame length {len} (max {MAX_CONTROL_FRAME_BYTES})");
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload).context("decode control JSON frame")?;
    Ok(Some(decoded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn control_frame_roundtrip_and_size_cap() {
        let req = ControlRequest::OpenHvSocket {
            vm_id: "vm-alpha".into(),
            port: 5000,
        };
        let mut wire = Vec::new();
        write_control_frame(&mut wire, &req).unwrap();

        let mut cursor = Cursor::new(wire);
        let decoded: ControlRequest = read_control_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, req);
        assert_eq!(
            read_control_frame::<_, ControlRequest>(&mut cursor).unwrap(),
            None
        );

        let huge_hdr = ((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
        let mut bad = Cursor::new(huge_hdr.to_vec());
        assert!(read_control_frame::<_, ControlRequest>(&mut bad).is_err());
    }

    #[test]
    fn vm_registry_enforces_explicit_hvsocket_port_allowlist() {
        let mut reg = VmRegistry::default();
        let runtime_id = Uuid::new_v4();
        let mut allowed = BTreeSet::new();
        allowed.insert(5000);
        reg.register_metadata(ManagedVmMetadata {
            vm_id: "vm-1".into(),
            runtime_id: runtime_id.to_string(),
            state: "Running".into(),
            allowed_ports: allowed,
            spec_digest: "abcd".into(),
            generation_id: None,
            timezone: None,
            locale: None,
            country_code: None,
            hostname: None,
            active_connections: 0,
            last_used_unix: 0,
            prewarmed: false,
        });

        let (rid, guid) = reg.lookup_hvsocket_target("vm-1", 5000).unwrap();
        assert_eq!(rid, runtime_id);
        assert_eq!(guid, "00001388-facb-11e6-bd58-64006a7986d3");

        assert!(reg.lookup_hvsocket_target("vm-1", 5001).is_err());
        assert!(reg.lookup_hvsocket_target("missing-vm", 5000).is_err());
    }

    #[test]
    fn ping_and_pong_control_frame_wire_schema_is_unified() {
        let req = ControlRequest::Ping {
            nonce: "deadbeef".into(),
        };
        let mut req_wire = Vec::new();
        write_control_frame(&mut req_wire, &req).unwrap();
        let req_len = u32::from_be_bytes(req_wire[0..4].try_into().unwrap()) as usize;
        assert_eq!(req_len, req_wire.len() - 4);
        let req_json: serde_json::Value = serde_json::from_slice(&req_wire[4..]).unwrap();
        assert_eq!(req_json["op"], "ping");
        assert_eq!(req_json["nonce"], "deadbeef");

        let resp = ControlResponse::Pong {
            nonce: "deadbeef".into(),
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
            caller_sid: "S-1-5-21-1-2-3-1001".into(),
            pipe: r"\\.\pipe\Berth-Selftest-1".into(),
            auth_verified: true,
            features: VMHOST_PROTOCOL_FEATURES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
        let mut resp_wire = Vec::new();
        write_control_frame(&mut resp_wire, &resp).unwrap();
        let resp_len = u32::from_be_bytes(resp_wire[0..4].try_into().unwrap()) as usize;
        assert_eq!(resp_len, resp_wire.len() - 4);
        let resp_json: serde_json::Value = serde_json::from_slice(&resp_wire[4..]).unwrap();
        assert_eq!(resp_json["status"], "pong");
        assert_eq!(resp_json["nonce"], "deadbeef");
        assert_eq!(resp_json["auth_verified"], true);

        let mut cursor = Cursor::new(resp_wire);
        let decoded: ControlResponse = read_control_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn reconcile_existing_vm_handles_running_stopped_mismatch_and_unavailable() {
        let rid = Uuid::new_v4();
        let mut ports = BTreeSet::new();
        ports.insert(5000);
        let existing = ManagedVmMetadata {
            vm_id: "vm-1".into(),
            runtime_id: rid.to_string(),
            state: "Running".into(),
            allowed_ports: ports,
            spec_digest: "digest-aaa".into(),
            generation_id: Some("gen-1".into()),
            timezone: Some("Asia/Shanghai".into()),
            locale: Some("zh_CN.UTF-8".into()),
            country_code: Some("CN".into()),
            hostname: None,
            active_connections: 0,
            last_used_unix: 100,
            prewarmed: false,
        };

        let live_running = HcsComputeSystemInfo {
            id: "vm-1".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: Some(format!("{{{rid}}}")),
        };
        assert_eq!(
            reconcile_existing_vm(
                &existing,
                "digest-aaa",
                LiveVmCheck::Properties(live_running.clone())
            ),
            ReconcileDecision::ReuseRunning {
                runtime_id: rid.to_string(),
                state: "Running".into(),
                allowed_ports: vec![5000],
            }
        );

        // Spec changed while Running -> explicit fail-closed SpecMismatch.
        match reconcile_existing_vm(
            &existing,
            "digest-bbb",
            LiveVmCheck::Properties(live_running),
        ) {
            ReconcileDecision::SpecMismatch { message } => {
                assert!(message.contains("digest-aaa"));
                assert!(message.contains("digest-bbb"));
            }
            other => panic!("expected SpecMismatch, got {other:?}"),
        }

        // VM stopped/crashed -> Recreate with terminate_existing=true.
        let live_stopped = HcsComputeSystemInfo {
            id: "vm-1".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Stopped".into(),
            runtime_id: Some(rid.to_string()),
        };
        match reconcile_existing_vm(
            &existing,
            "digest-aaa",
            LiveVmCheck::Properties(live_stopped),
        ) {
            ReconcileDecision::Recreate {
                terminate_existing, ..
            } => assert!(terminate_existing),
            other => panic!("expected Recreate, got {other:?}"),
        }

        // Unavailable HCS properties must fail closed (preserving handle so
        // `should_terminate_on_last_handle_closed` never kills a live VM on a hiccup).
        assert!(matches!(
            reconcile_existing_vm(
                &existing,
                "digest-aaa",
                LiveVmCheck::Unavailable("transient HCS query timeout".into()),
            ),
            ReconcileDecision::SpecMismatch { .. }
        ));

        // Running VM omitting RuntimeId must fail closed preserving handle.
        let running_no_rid = HcsComputeSystemInfo {
            id: "vm-1".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: None,
        };
        assert!(matches!(
            reconcile_existing_vm(
                &existing,
                "digest-aaa",
                LiveVmCheck::Properties(running_no_rid)
            ),
            ReconcileDecision::SpecMismatch { .. }
        ));

        // Running VM has different live RuntimeId -> fail-closed SpecMismatch.
        let replaced = HcsComputeSystemInfo {
            id: "vm-1".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: Some(Uuid::new_v4().to_string()),
        };
        assert!(matches!(
            reconcile_existing_vm(&existing, "digest-aaa", LiveVmCheck::Properties(replaced)),
            ReconcileDecision::SpecMismatch { .. }
        ));
    }

    #[test]
    fn relay_bidirectional_tears_down_promptly_when_peer_stalls() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Instant;

        struct StalledReadEndpoint {
            cancelled: AtomicBool,
            cancel_calls: AtomicUsize,
        }

        impl RelayEndpoint for StalledReadEndpoint {
            fn read_chunk(&self, _buf: &mut [u8], stop: &AtomicBool) -> io::Result<usize> {
                while !stop.load(Ordering::Acquire) && !self.cancelled.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
            }

            fn write_all(&self, _data: &[u8], stop: &AtomicBool) -> io::Result<()> {
                if stop.load(Ordering::Acquire) || self.cancelled.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                Ok(())
            }

            fn cancel(&self) {
                self.cancel_calls.fetch_add(1, Ordering::SeqCst);
                self.cancelled.store(true, Ordering::SeqCst);
            }
        }

        struct ImmediateEofEndpoint {
            cancelled: AtomicBool,
        }

        impl RelayEndpoint for ImmediateEofEndpoint {
            fn read_chunk(&self, _buf: &mut [u8], _stop: &AtomicBool) -> io::Result<usize> {
                Ok(0)
            }

            fn write_all(&self, _data: &[u8], _stop: &AtomicBool) -> io::Result<()> {
                Ok(())
            }

            fn cancel(&self) {
                self.cancelled.store(true, Ordering::SeqCst);
            }
        }

        let pipe_like = Arc::new(StalledReadEndpoint {
            cancelled: AtomicBool::new(false),
            cancel_calls: AtomicUsize::new(0),
        });
        let hv_like = Arc::new(ImmediateEofEndpoint {
            cancelled: AtomicBool::new(false),
        });

        let start = Instant::now();
        relay_bidirectional(Arc::clone(&pipe_like), Arc::clone(&hv_like));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "relay teardown stalled"
        );
        assert!(pipe_like.cancelled.load(Ordering::Acquire));
        assert!(hv_like.cancelled.load(Ordering::Acquire));
        assert!(pipe_like.cancel_calls.load(Ordering::Acquire) >= 1);
    }

    #[test]
    fn hcs_enum_termination_check_confirms_absent_and_stopped_and_fails_closed_when_live() {
        let rid = Uuid::new_v4().to_string();
        let other_rid = Uuid::new_v4().to_string();
        let wsl_only = vec![HcsComputeSystemInfo {
            id: "A06782B7-F1C7-456E-B968-842BB27BBD15".into(),
            system_type: "VirtualMachine".into(),
            owner: "WSL".into(),
            state: "Running".into(),
            runtime_id: Some(other_rid.clone()),
        }];

        // Self-powered-off LinuxKernelDirect VM disappears from HCS enumeration.
        assert!(is_vm_absent_or_stopped_in_enum("vm-acct-26", &wsl_only));

        // Still running with matching RuntimeId -> NOT terminated.
        let mut with_running = wsl_only.clone();
        with_running.push(HcsComputeSystemInfo {
            id: "vm-acct-26".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: Some(rid.clone()),
        });
        assert!(!is_vm_absent_or_stopped_in_enum(
            "vm-acct-26",
            &with_running
        ));

        // Paused / unknown / empty state -> fail closed (NOT terminated).
        for state in ["Paused", "Stopping", ""] {
            let entries = vec![HcsComputeSystemInfo {
                id: "vm-acct-26".into(),
                system_type: "VirtualMachine".into(),
                owner: "berth-vmhost".into(),
                state: state.into(),
                runtime_id: Some(rid.clone()),
            }];
            assert!(
                !is_vm_absent_or_stopped_in_enum("vm-acct-26", &entries),
                "state={state:?} must fail closed"
            );
        }

        // Explicit terminal states -> terminated.
        for state in ["Stopped", "Off", "Terminated", "Exited"] {
            let entries = vec![HcsComputeSystemInfo {
                id: "vm-acct-26".into(),
                system_type: "VirtualMachine".into(),
                owner: "berth-vmhost".into(),
                state: state.into(),
                runtime_id: Some(rid.clone()),
            }];
            assert!(
                is_vm_absent_or_stopped_in_enum("vm-acct-26", &entries),
                "state={state:?} should be terminal"
            );
        }

        // Concurrent replacement with a different RuntimeId still Running -> fail closed!
        let replaced = vec![HcsComputeSystemInfo {
            id: "vm-acct-26".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: Some(other_rid),
        }];
        assert!(!is_vm_absent_or_stopped_in_enum("vm-acct-26", &replaced));

        // Running entry with missing RuntimeId -> fail closed.
        let missing_rid = vec![HcsComputeSystemInfo {
            id: "vm-acct-26".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: None,
        }];
        assert!(!is_vm_absent_or_stopped_in_enum("vm-acct-26", &missing_rid));

        // Strict enumeration parser rejects empty / null / non-array / missing-Id documents.
        assert!(crate::hcs_ffi::parse_enumerate_compute_systems_strict("").is_err());
        assert!(crate::hcs_ffi::parse_enumerate_compute_systems_strict("null").is_err());
        assert!(crate::hcs_ffi::parse_enumerate_compute_systems_strict("{}").is_err());
        assert!(crate::hcs_ffi::parse_enumerate_compute_systems_strict("[{}]").is_err());
        assert!(
            crate::hcs_ffi::parse_enumerate_compute_systems_strict(r#"[{"State":"Running"}]"#)
                .is_err()
        );
        assert!(
            crate::hcs_ffi::parse_enumerate_compute_systems_strict(r#"[{"Id":"   "}]"#).is_err()
        );
        assert!(
            crate::hcs_ffi::parse_enumerate_compute_systems_strict("[]")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn reconcile_policy_recycles_idle_drift_and_blocks_active_sessions() {
        let rid = Uuid::new_v4();
        let mut ports = BTreeSet::new();
        ports.insert(5000);
        let existing = ManagedVmMetadata {
            vm_id: "vm-acct-30".into(),
            runtime_id: rid.to_string(),
            state: "Running".into(),
            allowed_ports: ports,
            spec_digest: "digest-old".into(),
            generation_id: Some("gen-old".into()),
            timezone: Some("Asia/Shanghai".into()),
            locale: Some("zh_CN.UTF-8".into()),
            country_code: Some("CN".into()),
            hostname: None,
            active_connections: 0,
            last_used_unix: 100,
            prewarmed: true,
        };
        let live_running = HcsComputeSystemInfo {
            id: "vm-acct-30".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: Some(rid.to_string()),
        };

        // Idle + drifted + recycle_if_idle=true -> Recreate cleanly.
        match reconcile_existing_vm_with_policy(
            &existing,
            "digest-new",
            LiveVmCheck::Properties(live_running.clone()),
            0,
            true,
        ) {
            ReconcileDecision::Recreate {
                terminate_existing,
                reason,
            } => {
                assert!(terminate_existing);
                assert!(reason.contains("drifted"));
            }
            other => panic!("expected Recreate on idle drift, got {other:?}"),
        }

        // Active session + drifted + recycle_if_idle=true -> FAIL CLOSED (Busy before any destructive decision)!
        assert!(matches!(
            reconcile_existing_vm_with_policy(
                &existing,
                "digest-new",
                LiveVmCheck::Properties(live_running.clone()),
                1,
                true,
            ),
            ReconcileDecision::Busy { .. }
        ));

        // Active session + transient unavailable HCS properties -> MUST STILL return Busy (never Recreate/drop handle)!
        assert!(matches!(
            reconcile_existing_vm_with_policy(
                &existing,
                "digest-old",
                LiveVmCheck::Unavailable("transient HCS query error".into()),
                1,
                true,
            ),
            ReconcileDecision::Busy { .. }
        ));

        // Active session + matching digest -> Busy (fail-closed exclusivity)!
        assert!(matches!(
            reconcile_existing_vm_with_policy(
                &existing,
                "digest-old",
                LiveVmCheck::Properties(live_running.clone()),
                1,
                true,
            ),
            ReconcileDecision::Busy { .. }
        ));

        // Idle + matching digest -> ReuseRunning!
        assert!(matches!(
            reconcile_existing_vm_with_policy(
                &existing,
                "digest-old",
                LiveVmCheck::Properties(live_running),
                0,
                true,
            ),
            ReconcileDecision::ReuseRunning { .. }
        ));
    }

    #[test]
    fn vm_registry_enforces_exclusive_connection_slots_and_releases_cleanly() {
        let mut reg = VmRegistry::default();
        let rid = Uuid::new_v4();
        let mut ports = BTreeSet::new();
        ports.insert(5000);
        reg.register_metadata(ManagedVmMetadata {
            vm_id: "vm-acct-1".into(),
            runtime_id: rid.to_string(),
            state: "Running".into(),
            allowed_ports: ports,
            spec_digest: "digest-1".into(),
            generation_id: Some("gen-1".into()),
            timezone: None,
            locale: None,
            country_code: None,
            hostname: None,
            active_connections: 0,
            last_used_unix: 0,
            prewarmed: true,
        });

        let (got_rid, _) = reg.try_acquire_connection("vm-acct-1", 5000).unwrap();
        assert_eq!(got_rid, rid);
        assert_eq!(reg.active_connections("vm-acct-1"), 1);
        assert!(!reg.get_metadata("vm-acct-1").unwrap().prewarmed);

        // Second concurrent connection fails closed while first is active.
        let err = reg.try_acquire_connection("vm-acct-1", 5000).unwrap_err();
        assert!(err.to_string().contains("is busy"));

        // Release frees slot for sequential reattach.
        reg.release_connection("vm-acct-1", &rid.to_string());
        assert_eq!(reg.active_connections("vm-acct-1"), 0);
        assert!(reg.try_acquire_connection("vm-acct-1", 5000).is_ok());
    }

    #[test]
    fn warm_vm_registry_file_persists_atomically_orders_mru_and_removes() {
        let dir = std::env::temp_dir().join(format!("berth-warm-reg-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let reg_path = dir.join("warm-vms.json");

        // Missing file loads as empty default.
        let mut file = WarmVmRegistryFile::load(&reg_path).unwrap();
        assert!(file.vms.is_empty());

        let mk_spec = |acct: &str| LinuxKernelDirectVmSpec {
            owner: "berth-vmhost".into(),
            schema_version: crate::hcs_ffi::HcsSchemaVersion { major: 2, minor: 2 },
            kernel_file_path: r"C:\Berth\vmlinux".into(),
            init_rd_path: None,
            kernel_cmd_line: "console=hvc0 root=/dev/sda rootfstype=ext4 rw".into(),
            processor_count: 2,
            memory_mb: 1024,
            allow_overcommit: true,
            scsi_attachments: LinuxKernelDirectVmSpec::three_layer_scsi(
                format!(r"C:\Berth\{acct}\home.vhdx.root-rw.vhdx"),
                r"C:\Berth\agents.vhdx",
                format!(r"C:\Berth\{acct}\home.vhdx"),
            ),
            hv_socket_system_id: None,
            vsock_ports: vec![5000],
            hv_socket_sddl: crate::hcs_ffi::DEFAULT_HVSOCKET_SDDL.into(),
            com1_named_pipe: None,
            generation_id: Some("gen-20261227-v870".into()),
            timezone: Some("Asia/Shanghai".into()),
            locale: Some("zh_CN.UTF-8".into()),
            country_code: Some("CN".into()),
            hostname: None,
            base_template_vhdx: Some(r"C:\Berth\base.vhdx".into()),
        };

        file.upsert("vm-acct-10", mk_spec("acct-10"), 100);
        file.upsert("vm-acct-30", mk_spec("acct-30"), 300);
        file.upsert("vm-acct-20", mk_spec("acct-20"), 200);
        file.save_atomic(&reg_path, "S-1-5-21-1-2-3-1001").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&reg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "warm-vms.json must be mode 0600 on Unix");
        }

        let mut reloaded = WarmVmRegistryFile::load(&reg_path).unwrap();
        assert_eq!(reloaded.vms.len(), 3);
        let ordered = reloaded.ordered_for_prewarm(2);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].vm_id, "vm-acct-30");
        assert_eq!(ordered[1].vm_id, "vm-acct-20");

        assert!(reloaded.remove("vm-acct-30"));
        reloaded
            .save_atomic(&reg_path, "S-1-5-21-1-2-3-1001")
            .unwrap();
        let reloaded2 = WarmVmRegistryFile::load(&reg_path).unwrap();
        assert!(!reloaded2.vms.contains_key("vm-acct-30"));
        assert_eq!(reloaded2.vms.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
