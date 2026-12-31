//! Library surface for `berth-vmhost`: HCS Schema v2 builder/FFI, Hyper-V Socket
//! (`AF_HYPERV`) GUID helpers, hardened Windows Named Pipe ACL/handshake, sparse
//! VHDX validation, and self-contained control framing.

pub mod hcs_ffi;
pub mod hvsocket;
pub mod pipe_acl;
pub mod vhdx;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hcs_ffi::{HcsComputeSystemInfo, HcsProbeReport, LinuxKernelDirectVmSpec};
use crate::hvsocket::{hv_service_guid_string, parse_guid};

/// Maximum JSON control frame size (1 MiB) to bound memory allocation on untrusted frames.
pub const MAX_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// Protocol feature capabilities advertised in `ControlResponse::Pong.features`.
pub const VMHOST_PROTOCOL_FEATURES: &[&str] = &[
    "warm_vm",
    "recycle_idle",
    "prewarm_registry",
    "multi_session",
    "runtime_bound_shutdown",
    "workflow_sync_truncated",
];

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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_id: Option<String>,
    },
    ShutdownVm {
        vm_id: String,
        #[serde(default)]
        force: bool,
        /// When `true`, refuses with an error if the VM is currently Running
        /// (used to cancel `Persisted` entries without racing a concurrent pre-warm).
        #[serde(default)]
        persisted_only: bool,
        /// Optional expected live HCS runtime ID; if provided and the currently
        /// managed runtime differs, the daemon refuses to terminate the replacement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_id: Option<String>,
    },
    /// Runtime-identity-bound shutdown operation that older daemons lacking
    /// `runtime_bound_shutdown` reject fail-closed during JSON deserialization
    /// instead of silently discarding `expected_runtime_id`!
    ShutdownVmBound {
        vm_id: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        persisted_only: bool,
        expected_runtime_id: String,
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
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    VmStopped {
        vm_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forced: Option<bool>,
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
    /// Authoritative Windows path to the VM's mutable home VHDX disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_disk_path: Option<String>,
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

/// Returns true ONLY when an HCS compute-system `State` affirmatively indicates
/// a clean poweroff (`Stopped` / `Off` / `Exited`) — strictly excluding `Aborted`
/// and `Terminated` so crashed/aborted/forced compute systems are never reported
/// as graceful shutdowns.
pub fn is_hcs_clean_stopped_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("Stopped")
        || state.eq_ignore_ascii_case("Off")
        || state.eq_ignore_ascii_case("Exited")
}

/// Returns true when an HCS compute-system `State` string explicitly denotes a
/// stopped/terminated compute system.
pub fn is_hcs_terminal_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("Stopped")
        || state.eq_ignore_ascii_case("Off")
        || state.eq_ignore_ascii_case("Terminated")
        || state.eq_ignore_ascii_case("Exited")
        || state.eq_ignore_ascii_case("Aborted")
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
///   (`Busy`/`SpecMismatch`) and NEVER terminated/recreated while clients are connected.
/// - A Running VM with `active_connections > 0` whose live `RuntimeId` AND
///   `desired_spec_digest` BOTH match cleanly returns `ReuseRunning` so sibling
///   sessions on the same account share the warm VM through `VmMuxHub`.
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
    let props = match live {
        LiveVmCheck::Unavailable(err) => {
            if active_connections > 0 {
                return ReconcileDecision::Busy {
                    message: format!(
                        "VM '{}' is busy ({active_connections} active session(s) connected; live HCS properties unavailable: {err})",
                        existing.vm_id
                    ),
                };
            }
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
        if active_connections > 0 {
            return ReconcileDecision::Busy {
                message: format!(
                    "VM '{}' is busy ({active_connections} active session(s) connected; live HCS state is '{}')",
                    existing.vm_id, props.state
                ),
            };
        }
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
        if active_connections > 0 {
            return ReconcileDecision::Busy {
                message: format!(
                    "VM '{}' is busy ({active_connections} active session(s) connected with spec digest '{}', requested '{}'); close active sessions before switching generation/region",
                    existing.vm_id, existing.spec_digest, desired_spec_digest
                ),
            };
        }
        // Round 10 P1-2: Never silently force-recycle a live Running multi-session
        // VM inside `EnsureVm` (even when `recycle_if_idle == true`), because a
        // crashed sibling may still have guest-side phantom recovery running inside
        // `berth-guestd`'s reaper barrier after `active_connections` drops to 0.
        // Require manager-mediated graceful shutdown with explicit `__shutdown_ready__`!
        let _ = recycle_if_idle;
        return ReconcileDecision::SpecMismatch {
            message: format!(
                "VM '{}' is already Running with mismatched spec digest (active='{}', requested='{}', active_connections={active_connections}); daemon-side force recycling is disabled on multi-session hosts — perform manager-mediated graceful shutdown first",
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

/// Handle returned by [`bridge_relay_endpoint_to_duplex`] giving callers both
/// immediate cancellation and bounded graceful write-drain synchronization
/// (so terminal frames such as `__shutdown_ready__` finish writing to the pipe
/// before `CancelIoEx` tears down the read side).
pub struct BridgeRelayHandle {
    read_stop: Arc<AtomicBool>,
    write_stop: Arc<AtomicBool>,
    writer_done: Arc<(StdMutex<bool>, Condvar)>,
    cancel_fn: Arc<dyn Fn() + Send + Sync>,
}

impl BridgeRelayHandle {
    /// Waits up to `timeout` for the duplex->endpoint writer thread to drain all
    /// buffered bytes after the async duplex side closes, then cancels any
    /// remaining blocked read on the underlying endpoint.
    pub fn drain_writer_and_stop(&self, timeout: Duration) {
        let (lock, cvar) = &*self.writer_done;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !*guard {
            let _ = cvar.wait_timeout_while(guard, timeout, |done| !*done);
        }
        self.stop_immediately();
    }

    /// Immediately cancels both read and write relay directions.
    pub fn stop_immediately(&self) {
        self.read_stop.store(true, Ordering::Release);
        self.write_stop.store(true, Ordering::Release);
        (self.cancel_fn)();
    }
}

/// Bridges any blocking [`RelayEndpoint`] (`OverlappedPipe` or `HvSocketStream`)
/// into a `tokio::io::DuplexStream` via two cancellable I/O relay threads.
pub fn bridge_relay_endpoint_to_duplex<E: RelayEndpoint>(
    endpoint: Arc<E>,
    rt: tokio::runtime::Handle,
) -> (tokio::io::DuplexStream, BridgeRelayHandle) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let read_stop = Arc::new(AtomicBool::new(false));
    let write_stop = Arc::new(AtomicBool::new(false));
    let writer_done = Arc::new((StdMutex::new(false), Condvar::new()));
    let (async_side, bridge_side) = tokio::io::duplex(256 * 1024);
    let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_side);

    let ep_rd = Arc::clone(&endpoint);
    let rd_stop = Arc::clone(&read_stop);
    let rt_rd = rt.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while !rd_stop.load(Ordering::Acquire) {
            match ep_rd.read_chunk(&mut buf, &rd_stop) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if rt_rd.block_on(bridge_wr.write_all(&buf[..n])).is_err() {
                        break;
                    }
                }
            }
        }
        rd_stop.store(true, Ordering::Release);
        // Half-close only the inbound duplex direction so the outbound writer
        // thread can still drain buffered responses (e.g. `__shutdown_ready__`).
        let _ = rt_rd.block_on(bridge_wr.shutdown());
    });

    let ep_wr = Arc::clone(&endpoint);
    let wr_stop = Arc::clone(&write_stop);
    let rd_stop_from_wr = Arc::clone(&read_stop);
    let done_signal = Arc::clone(&writer_done);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        let mut write_failed = false;
        while !wr_stop.load(Ordering::Acquire) {
            match rt.block_on(bridge_rd.read(&mut buf)) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ep_wr.write_all(&buf[..n], &wr_stop).is_err() {
                        write_failed = true;
                        break;
                    }
                }
            }
        }
        wr_stop.store(true, Ordering::Release);
        if write_failed {
            rd_stop_from_wr.store(true, Ordering::Release);
            ep_wr.cancel();
        }
        let (lock, cvar) = &*done_signal;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
    });

    let cancel_ep = endpoint;
    let handle = BridgeRelayHandle {
        read_stop,
        write_stop,
        writer_done,
        cancel_fn: Arc::new(move || cancel_ep.cancel()),
    };

    (async_side, handle)
}

/// Computes `<home.vhdx>.lock` for a `LinuxKernelDirectVmSpec`'s mutable home disk.
/// Extracts the authoritative Windows path to a `LinuxKernelDirectVmSpec`'s
/// mutable home disk (LUN 2 RW, or first writable non-root SCSI disk).
pub fn home_disk_path_from_spec(spec: &LinuxKernelDirectVmSpec) -> Option<String> {
    let home_disk = spec
        .scsi_attachments
        .iter()
        .find(|d| d.lun == 2 && !d.read_only)
        .or_else(|| {
            spec.scsi_attachments
                .iter()
                .find(|d| !d.read_only && d.lun > 0)
        })?;
    let trimmed = home_disk.path.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub fn home_disk_lock_path_from_spec(spec: &LinuxKernelDirectVmSpec) -> Option<PathBuf> {
    let home_disk = spec
        .scsi_attachments
        .iter()
        .find(|d| d.lun == 2 && !d.read_only)
        .or_else(|| {
            spec.scsi_attachments
                .iter()
                .find(|d| !d.read_only && d.lun > 0)
        })?;
    let p = Path::new(home_disk.path.trim());
    let file_name = p.file_name()?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    Some(p.with_file_name(lock_name))
}

/// Computes `<home.vhdx>.session.lock` for a `LinuxKernelDirectVmSpec`'s mutable home disk.
pub fn session_lock_path_from_spec(spec: &LinuxKernelDirectVmSpec) -> Option<PathBuf> {
    let home_disk = spec
        .scsi_attachments
        .iter()
        .find(|d| d.lun == 2 && !d.read_only)
        .or_else(|| {
            spec.scsi_attachments
                .iter()
                .find(|d| !d.read_only && d.lun > 0)
        })?;
    let p = Path::new(home_disk.path.trim());
    let file_name = p.file_name()?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".session.lock");
    Some(p.with_file_name(lock_name))
}

/// Exclusive OS-enforced `<home.vhdx>.lock` guard held by `berth-vmhost` for the
/// entire lifetime of a running warm VM so direct-mode (`BERTH_VM_NO_WARM=1`)
/// clients and concurrent stops cannot race rootfs preparation or image pins.
pub struct VmLifetimeDiskLock {
    path: PathBuf,
    file: std::fs::File,
}

impl VmLifetimeDiskLock {
    pub fn acquire_lock_path(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create lock parent dir '{}'", parent.display()))?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("open VM lifetime disk lock '{}'", lock_path.display()))?;
        file.try_lock().map_err(|_| {
            anyhow::anyhow!(
                "VM home disk is busy (lifetime lock '{}' held by another process)",
                lock_path.display()
            )
        })?;
        Ok(Self {
            path: lock_path.to_path_buf(),
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for VmLifetimeDiskLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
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
    #[cfg(windows)]
    disk_locks: BTreeMap<String, VmLifetimeDiskLock>,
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

    /// Atomically validates the optional expected runtime identity, checks the
    /// HvSocket port allowlist, enforces the bounded multi-session concurrency
    /// cap ([`berth_protocol::MAX_HUB_CLIENTS`]), and reserves one active
    /// connection slot for `vm_id`.
    pub fn try_acquire_connection(
        &mut self,
        vm_id: &str,
        port: u32,
        expected_runtime_id: Option<&str>,
    ) -> Result<(Uuid, String)> {
        let entry = self
            .entries
            .get_mut(vm_id)
            .ok_or_else(|| anyhow::anyhow!("unknown VM '{vm_id}'"))?;
        if let Some(expected) = expected_runtime_id
            && !expected.is_empty()
            && !entry.runtime_id.eq_ignore_ascii_case(expected)
        {
            bail!(
                "VM '{vm_id}' runtime_id mismatch (expected '{expected}', live '{}'); refusing to attach to replaced VM",
                entry.runtime_id
            );
        }
        if !entry.allowed_ports.contains(&port) {
            bail!(
                "vsock port {port} is not declared in VM '{vm_id}' HvSocket ServiceTable allowlist"
            );
        }
        if entry.active_connections >= berth_protocol::MAX_HUB_CLIENTS {
            bail!(
                "VM '{vm_id}' is busy ({} active session(s) connected; max {}); close an existing session or select another account",
                entry.active_connections,
                berth_protocol::MAX_HUB_CLIENTS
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
        disk_lock: Option<VmLifetimeDiskLock>,
    ) {
        let id = meta.vm_id.clone();
        self.entries.insert(id.clone(), meta);
        self.handles.insert(id.clone(), handle);
        if let Some(lock) = disk_lock {
            self.disk_locks.insert(id, lock);
        } else {
            self.disk_locks.remove(&id);
        }
    }

    #[cfg(windows)]
    pub fn remove_if_runtime_matches(
        &mut self,
        vm_id: &str,
        runtime_id: &str,
    ) -> Option<(
        Arc<crate::hcs_ffi::HcsComputeSystem>,
        Option<VmLifetimeDiskLock>,
    )> {
        let matches = self
            .entries
            .get(vm_id)
            .is_some_and(|e| e.runtime_id.eq_ignore_ascii_case(runtime_id));
        if !matches {
            return None;
        }
        self.entries.remove(vm_id);
        let handle = self.handles.remove(vm_id)?;
        let disk_lock = self.disk_locks.remove(vm_id);
        Some((handle, disk_lock))
    }

    #[cfg(windows)]
    pub fn take_handle(
        &mut self,
        vm_id: &str,
    ) -> Option<(
        Arc<crate::hcs_ffi::HcsComputeSystem>,
        Option<VmLifetimeDiskLock>,
    )> {
        self.entries.remove(vm_id);
        let handle = self.handles.remove(vm_id)?;
        let disk_lock = self.disk_locks.remove(vm_id);
        Some((handle, disk_lock))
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
            expected_runtime_id: Some("11111111-2222-3333-4444-555555555555".into()),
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
            home_disk_path: None,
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
            home_disk_path: None,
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
            home_disk_path: None,
        };
        let live_running = HcsComputeSystemInfo {
            id: "vm-acct-30".into(),
            system_type: "VirtualMachine".into(),
            owner: "berth-vmhost".into(),
            state: "Running".into(),
            runtime_id: Some(rid.to_string()),
        };

        // Round 10 P1-2: Even when idle + drifted + recycle_if_idle=true, live
        // Running multi-session VMs MUST NOT be force-recycled by the daemon
        // without manager-mediated guest `__shutdown_ready__` confirmation!
        match reconcile_existing_vm_with_policy(
            &existing,
            "digest-new",
            LiveVmCheck::Properties(live_running.clone()),
            0,
            true,
        ) {
            ReconcileDecision::SpecMismatch { message } => {
                assert!(message.contains("mismatched spec digest"));
                assert!(message.contains("manager-mediated graceful shutdown"));
            }
            other => panic!("expected SpecMismatch on live idle drift, got {other:?}"),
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

        // Active session + matching digest -> ReuseRunning (multi-session hub sharing)!
        assert!(matches!(
            reconcile_existing_vm_with_policy(
                &existing,
                "digest-old",
                LiveVmCheck::Properties(live_running.clone()),
                1,
                true,
            ),
            ReconcileDecision::ReuseRunning { .. }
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
    fn vm_registry_allows_bounded_multi_session_slots_and_releases_cleanly() {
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
            home_disk_path: None,
        });

        let stale_rid = Uuid::new_v4().to_string();
        let mismatch = reg
            .try_acquire_connection("vm-acct-1", 5000, Some(&stale_rid))
            .unwrap_err();
        assert!(
            mismatch.to_string().contains("runtime_id mismatch"),
            "stale expected_runtime_id MUST be rejected before reserving slot: {mismatch}"
        );
        assert_eq!(reg.active_connections("vm-acct-1"), 0);

        let (got_rid, _) = reg
            .try_acquire_connection("vm-acct-1", 5000, Some(&rid.to_string().to_uppercase()))
            .unwrap();
        assert_eq!(got_rid, rid);
        assert_eq!(reg.active_connections("vm-acct-1"), 1);
        assert!(!reg.get_metadata("vm-acct-1").unwrap().prewarmed);

        // Concurrent sibling sessions succeed up to MAX_HUB_CLIENTS.
        for expected in 2..=berth_protocol::MAX_HUB_CLIENTS {
            let (rid_n, _) = reg
                .try_acquire_connection("vm-acct-1", 5000, Some(&rid.to_string()))
                .unwrap();
            assert_eq!(rid_n, rid);
            assert_eq!(reg.active_connections("vm-acct-1"), expected);
        }

        // Exceeding MAX_HUB_CLIENTS fails closed with "is busy".
        let err = reg
            .try_acquire_connection("vm-acct-1", 5000, None)
            .unwrap_err();
        assert!(err.to_string().contains("is busy"));

        // Release frees slots cleanly.
        reg.release_connection("vm-acct-1", &rid.to_string());
        assert_eq!(
            reg.active_connections("vm-acct-1"),
            berth_protocol::MAX_HUB_CLIENTS - 1
        );
        assert!(reg.try_acquire_connection("vm-acct-1", 5000, None).is_ok());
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

    #[test]
    fn bridge_relay_handle_drains_queued_bytes_before_stopping_read_side() {
        use tokio::io::AsyncWriteExt as _;

        struct SlowWriteEndpoint {
            written: StdMutex<Vec<u8>>,
            cancelled: AtomicBool,
        }

        impl RelayEndpoint for SlowWriteEndpoint {
            fn read_chunk(&self, _buf: &mut [u8], stop: &AtomicBool) -> io::Result<usize> {
                while !stop.load(Ordering::Acquire) && !self.cancelled.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(0)
            }

            fn write_all(&self, data: &[u8], _stop: &AtomicBool) -> io::Result<()> {
                std::thread::sleep(Duration::from_millis(40));
                self.written
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .extend_from_slice(data);
                Ok(())
            }

            fn cancel(&self) {
                self.cancelled.store(true, Ordering::Release);
            }
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let ep = Arc::new(SlowWriteEndpoint {
            written: StdMutex::new(Vec::new()),
            cancelled: AtomicBool::new(false),
        });
        let (mut duplex, handle) =
            bridge_relay_endpoint_to_duplex(Arc::clone(&ep), rt.handle().clone());
        rt.block_on(async {
            duplex.write_all(b"__shutdown_ready__").await.unwrap();
            duplex.shutdown().await.unwrap();
        });
        drop(duplex);

        handle.drain_writer_and_stop(Duration::from_secs(2));
        assert_eq!(
            ep.written.lock().unwrap().as_slice(),
            b"__shutdown_ready__",
            "drain_writer_and_stop MUST deliver all queued bytes before cancelling pipe I/O"
        );
        assert!(ep.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn vm_lifetime_disk_lock_excludes_concurrent_lockers_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!("berth-vm-disk-lock-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let home_vhdx = dir.join("home.vhdx");
        std::fs::write(&home_vhdx, b"vhdx").unwrap();

        let spec = LinuxKernelDirectVmSpec {
            owner: "berth-vmhost".into(),
            schema_version: crate::hcs_ffi::HcsSchemaVersion { major: 2, minor: 2 },
            kernel_file_path: dir.join("vmlinux").to_string_lossy().into_owned(),
            init_rd_path: None,
            kernel_cmd_line: "console=hvc0".into(),
            processor_count: 2,
            memory_mb: 1024,
            allow_overcommit: true,
            scsi_attachments: LinuxKernelDirectVmSpec::three_layer_scsi(
                dir.join("base.vhdx").to_string_lossy().into_owned(),
                dir.join("agents.vhdx").to_string_lossy().into_owned(),
                home_vhdx.to_string_lossy().into_owned(),
            ),
            hv_socket_system_id: None,
            vsock_ports: vec![5000],
            hv_socket_sddl: crate::hcs_ffi::DEFAULT_HVSOCKET_SDDL.into(),
            com1_named_pipe: None,
            generation_id: Some("gen-1".into()),
            timezone: None,
            locale: None,
            country_code: None,
            hostname: None,
            base_template_vhdx: None,
        };

        let lock_path = home_disk_lock_path_from_spec(&spec).expect("home disk lock path");
        assert_eq!(lock_path, dir.join("home.vhdx.lock"));
        let session_lock_path = session_lock_path_from_spec(&spec).expect("session disk lock path");
        assert_eq!(session_lock_path, dir.join("home.vhdx.session.lock"));

        let lock1 = VmLifetimeDiskLock::acquire_lock_path(&lock_path).expect("acquire lock 1");
        let err = VmLifetimeDiskLock::acquire_lock_path(&lock_path)
            .err()
            .expect("second exclusive lock must fail while held");
        assert!(err.to_string().contains("is busy"));

        drop(lock1);
        let _lock2 = VmLifetimeDiskLock::acquire_lock_path(&lock_path)
            .expect("lock must succeed after drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_p1_12_shutdown_vm_bound_fails_closed_against_legacy_87434fb_decoder() {
        assert!(
            VMHOST_PROTOCOL_FEATURES.contains(&"runtime_bound_shutdown"),
            "berth-vmhost must advertise runtime_bound_shutdown capability"
        );

        #[derive(Debug, Deserialize)]
        #[serde(tag = "op", rename_all = "snake_case")]
        #[allow(dead_code)]
        enum Legacy87434fbControlRequest {
            Probe,
            Ping {
                nonce: String,
            },
            ShutdownVm {
                vm_id: String,
                force: bool,
                persisted_only: bool,
            },
            ListVms,
            Quiesce {
                enable: bool,
            },
        }

        let bound_req = ControlRequest::ShutdownVmBound {
            vm_id: "vm-acct-1".into(),
            force: true,
            persisted_only: false,
            expected_runtime_id: "rt-live-1".into(),
        };
        let wire = serde_json::to_string(&bound_req).unwrap();
        let legacy_decode = serde_json::from_str::<Legacy87434fbControlRequest>(&wire);
        assert!(
            legacy_decode.is_err(),
            "legacy 87434fb daemon decoder MUST fail closed on ShutdownVmBound instead of ignoring expected_runtime_id"
        );
        let roundtrip: ControlRequest = serde_json::from_str(&wire).unwrap();
        assert_eq!(roundtrip, bound_req);
    }
}
