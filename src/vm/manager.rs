//! Per-account shared Micro-VM lifecycle orchestrator (`VmManager`).
//!
//! Guarantees:
//! - **1 shared Micro-VM per active `account_key`**: concurrent interactive
//!   terminals and `berth exec` calls for the same account reuse one booted VM
//!   and `GuestTransport`, each receiving a unique `session_id` (isolated
//!   `mntns + netns` inside `berth-guestd`).
//! - **Full cross-account parallelism**: per-account async locks allow
//!   distinct accounts to boot, execute, and shut down concurrently without
//!   blocking one another.
//! - **Single-writer lock on `home.img`**: acquires both an in-process registry
//!   guard and an OS-level exclusive advisory lock (`home.img.lock`), failing
//!   closed with [`VmError::LockConflict`] on contention.
//! - **Idle auto-shutdown with `fstrim`**: once a VM has zero active sessions
//!   for `idle_timeout` (default 20 min, configurable within policy),
//!   [`VmManager::reap_idle_vms`] sends `ControlMessage::Shutdown { fstrim: true }`,
//!   invokes `backend.shutdown_graceful(handle, true, grace)`, and releases
//!   both the `home.img` lock and any pinned [`ImageStore`] reference.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use berth_protocol::ControlMessage;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::vm::backend::{
    AccountVmSpec, DEFAULT_IDLE_SHUTDOWN_TIMEOUT, DEFAULT_SHUTDOWN_GRACE, RegionalProfile,
    VmBackend, VmError, VmHandle,
};
use crate::vm::image_store::ImageStore;
use crate::vm::transport::GuestTransport;

/// Configuration for [`VmManager`].
#[derive(Debug, Clone)]
pub struct VmManagerConfig {
    pub default_idle_timeout: Duration,
    pub shutdown_grace: Duration,
    pub fstrim_on_idle_shutdown: bool,
    /// Optional bounded duration to wait for an exclusive `home.img.lock` held
    /// by another local process (e.g., concurrent `berth exec` or a previous
    /// session finishing graceful shutdown). Zero fails immediately.
    pub home_lock_wait_timeout: Duration,
}

impl Default for VmManagerConfig {
    fn default() -> Self {
        Self {
            default_idle_timeout: DEFAULT_IDLE_SHUTDOWN_TIMEOUT,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            fstrim_on_idle_shutdown: true,
            home_lock_wait_timeout: Duration::ZERO,
        }
    }
}

/// Metadata recorded for one active terminal or `exec` session sharing a VM.
#[derive(Debug, Clone)]
pub struct ActiveSessionInfo {
    pub session_id: String,
    pub label: String,
    pub started_at: Instant,
}

/// Active session lease returned by [`VmManager::acquire_session`].
///
/// Multiple concurrent leases for the same `account_key` share the same
/// [`VmHandle`] and [`GuestTransport`], while carrying distinct `session_id`s.
#[derive(Clone)]
pub struct VmSessionLease {
    pub account_key: String,
    pub session_id: String,
    pub handle: VmHandle,
    pub transport: GuestTransport,
}

impl std::fmt::Debug for VmSessionLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmSessionLease")
            .field("account_key", &self.account_key)
            .field("session_id", &self.session_id)
            .field("vm_id", &self.handle.vm_id)
            .field("runtime_id", &self.handle.runtime_id)
            .finish()
    }
}

/// Snapshot of a running account VM managed by [`VmManager`].
#[derive(Debug, Clone)]
pub struct ManagedVmSnapshot {
    pub account_key: String,
    pub handle: VmHandle,
    pub active_session_ids: Vec<String>,
    pub idle_since: Option<Instant>,
    pub idle_timeout: Duration,
}

/// Single-writer exclusive lock guard for an account's `home.img` disk.
pub(crate) struct HomeDiskLock {
    lock_path: PathBuf,
    _file: File,
}

impl HomeDiskLock {
    pub(crate) fn acquire(home_disk_path: &Path) -> Result<Self, VmError> {
        let lock_path = lock_path_for_home_disk(home_disk_path);
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        {
            let mut active = in_process_disk_locks()
                .lock()
                .expect("home disk lock table poisoned");
            if active.contains(&lock_path) {
                return Err(VmError::LockConflict(format!(
                    "home disk '{}' is already exclusively locked by another active VM",
                    home_disk_path.display()
                )));
            }
            active.insert(lock_path.clone());
        }

        let file_res = (|| -> Result<File, VmError> {
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)?;
            file.try_lock().map_err(|_| {
                VmError::LockConflict(format!(
                    "home disk '{}' is exclusively locked by another process ({})",
                    home_disk_path.display(),
                    lock_path.display()
                ))
            })?;
            Ok(file)
        })();

        match file_res {
            Ok(file) => Ok(Self {
                lock_path,
                _file: file,
            }),
            Err(err) => {
                in_process_disk_locks()
                    .lock()
                    .expect("home disk lock table poisoned")
                    .remove(&lock_path);
                Err(err)
            }
        }
    }
}

impl Drop for HomeDiskLock {
    fn drop(&mut self) {
        // Explicitly release the OS advisory lock before closing the fd so a
        // concurrent `Command::spawn` (between fork and execve/O_CLOEXEC) in
        // another thread can never transiently keep the flock alive across an
        // immediate idle-VM retirement and cold re-acquire.
        let _ = self._file.unlock();
        in_process_disk_locks()
            .lock()
            .expect("home disk lock table poisoned")
            .remove(&self.lock_path);
    }
}

fn in_process_disk_locks() -> &'static StdMutex<HashSet<PathBuf>> {
    static LOCKS: OnceLock<StdMutex<HashSet<PathBuf>>> = OnceLock::new();
    LOCKS.get_or_init(|| StdMutex::new(HashSet::new()))
}

fn lock_path_for_home_disk(home_disk: &Path) -> PathBuf {
    let mut name = home_disk
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "home.img".into());
    name.push(".lock");
    home_disk.with_file_name(name)
}

struct ImagePin {
    store: Arc<ImageStore>,
    vm_id: String,
    released: bool,
}

impl ImagePin {
    fn acquire(store: &Arc<ImageStore>, vm_id: &str, generation_id: &str) -> Result<Self, VmError> {
        store.acquire_ref(vm_id, Some(generation_id))?;
        Ok(Self {
            store: Arc::clone(store),
            vm_id: vm_id.to_string(),
            released: false,
        })
    }

    /// Releases the on-disk `refs/<vm_id>.ref` ONLY after VM termination is confirmed
    /// (or when boot failed before starting a VM). Dropping without calling this
    /// preserves the on-disk pin defensively so GC cannot reclaim a live VM's generation.
    fn release_confirmed(mut self) {
        if !self.released {
            self.released = true;
            let _ = self.store.release_ref(&self.vm_id);
        }
    }
}

/// Exclusive ownership bundle holding `HomeDiskLock`, optional `ImagePin`, and
/// optional disposable per-VM writable rootfs clone until VM termination is confirmed.
struct VmResourceLease {
    home_lock: Option<HomeDiskLock>,
    image_pin: Option<ImagePin>,
    disposable_root_path: Option<PathBuf>,
}

impl VmResourceLease {
    fn new(
        home_lock: HomeDiskLock,
        image_pin: Option<ImagePin>,
        disposable_root_path: Option<PathBuf>,
    ) -> Self {
        Self {
            home_lock: Some(home_lock),
            image_pin,
            disposable_root_path,
        }
    }

    fn release_confirmed(mut self) {
        if let Some(root_clone) = self.disposable_root_path.take() {
            let _ = std::fs::remove_file(&root_clone);
        }
        if let Some(pin) = self.image_pin.take() {
            pin.release_confirmed();
        }
        let _ = self.home_lock.take();
    }
}

/// Prepares a disposable per-VM writable clone of a verified golden `ext4` rootfs
/// image next to `home_disk_path` (same filesystem volume so APFS `cp -c` / Linux
/// `cp --reflink=auto` performs an instant zero-byte COW clone).
fn prepare_disposable_ext4_root_clone(
    golden_base: &Path,
    home_disk_path: &Path,
) -> Result<PathBuf, VmError> {
    let parent = home_disk_path.parent().ok_or_else(|| {
        VmError::InvalidConfig(format!(
            "home_disk_path '{}' has no parent directory for disposable root clone",
            home_disk_path.display()
        ))
    })?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let is_vhdx = golden_base
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"));
    let home_name = home_disk_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("home.img");
    let ext = if is_vhdx { "vhdx" } else { "ext4" };
    // Scope clone path strictly to the locked `home_disk_path` filename so two
    // accounts sharing one parent directory can never collide on `root-rw.*`.
    let clone_path = parent.join(format!("{home_name}.root-rw.{ext}"));
    let tmp_clone = parent.join(format!(
        ".{home_name}.root-rw.{}.{}.{ext}.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    ));

    // Clear any stale clone left behind by an unclean host crash (safe: we hold HomeDiskLock).
    let _ = std::fs::remove_file(&clone_path);
    let _ = std::fs::remove_file(&tmp_clone);

    let cloned = clone_file_cow_or_copy(golden_base, &tmp_clone);
    if let Err(err) = cloned {
        let _ = std::fs::remove_file(&tmp_clone);
        return Err(VmError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "failed to clone base rootfs '{}' -> '{}': {err}",
                golden_base.display(),
                clone_path.display()
            ),
        )));
    }
    if let Err(err) = std::fs::rename(&tmp_clone, &clone_path) {
        let _ = std::fs::remove_file(&tmp_clone);
        return Err(VmError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "failed to publish disposable rootfs clone '{}': {err}",
                clone_path.display()
            ),
        )));
    }
    Ok(clone_path)
}

#[cfg(target_os = "linux")]
fn is_wsl_windows_drive_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    let Some(rest) = s.strip_prefix("/mnt/") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b'/'
}

#[cfg(target_os = "linux")]
fn is_safe_cmd_copy_arg(win_path: &str) -> bool {
    !win_path.is_empty()
        && !win_path.chars().any(|c| {
            matches!(
                c,
                '&' | '|' | '<' | '>' | '^' | '%' | '"' | '\n' | '\r' | '\0'
            )
        })
}

fn clone_file_cow_or_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(st) = std::process::Command::new("/bin/cp")
            .arg("-c")
            .arg(src)
            .arg(dst)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            && st.success()
        {
            return Ok(());
        }
        let _ = std::fs::remove_file(dst);
    }
    #[cfg(target_os = "linux")]
    {
        // Under WSL2, copying a large base VHDX across two `/mnt/<drive>/...` paths
        // via Linux `cp` round-trips every byte through the 9p filesystem bridge.
        // Prefer native Windows NTFS local copy via `cmd.exe /D /C copy /B /Y`,
        // verifying exit code + destination file length before falling back.
        if crate::vm::detect_wsl2()
            && is_wsl_windows_drive_path(src)
            && is_wsl_windows_drive_path(dst)
            && let (Ok(win_src), Ok(win_dst)) = (
                crate::vm::to_windows_path(src),
                crate::vm::to_windows_path(dst),
            )
            && is_safe_cmd_copy_arg(&win_src)
            && is_safe_cmd_copy_arg(&win_dst)
            && let Ok(src_len) = std::fs::metadata(src).map(|m| m.len())
        {
            if let Ok(st) = std::process::Command::new("/mnt/c/Windows/System32/cmd.exe")
                .args(["/D", "/C", "copy", "/B", "/Y", &win_src, &win_dst])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                && st.success()
                && dst.is_file()
                && std::fs::metadata(dst).map(|m| m.len()).ok() == Some(src_len)
            {
                return Ok(());
            }
            let _ = std::fs::remove_file(dst);
        }
        if let Ok(st) = std::process::Command::new("cp")
            .arg("--reflink=auto")
            .arg("--sparse=auto")
            .arg(src)
            .arg(dst)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            && st.success()
        {
            return Ok(());
        }
        let _ = std::fs::remove_file(dst);
    }
    std::fs::copy(src, dst)?;
    Ok(())
}

struct ManagedAccountVm {
    handle: VmHandle,
    transport: GuestTransport,
    regional_profile: Option<RegionalProfile>,
    sessions: BTreeMap<String, ActiveSessionInfo>,
    idle_since: Option<Instant>,
    idle_timeout: Duration,
    resources: VmResourceLease,
}

/// Holds exclusive disk lock + image pin for a VM whose termination could not yet
/// be confirmed (both graceful shutdown and force_kill failed), preventing disk
/// corruption or GC deletion until termination succeeds.
struct RetainedUnconfirmedVm {
    account_key: String,
    handle: VmHandle,
    resources: VmResourceLease,
    /// When `Some`, teardown was refused to avoid destroying unpreserved
    /// volatile phantom session data; `retry_retained_for_account` MUST NOT
    /// escalate to `force_kill` while set!
    protected_unpreserved_reason: Option<String>,
}

type InFlightHandlesMap = HashMap<String, (VmHandle, Option<GuestTransport>)>;

/// Platform-agnostic Micro-VM lifecycle orchestrator managing 1 shared VM per `account_key`.
pub struct VmManager {
    backend: Arc<dyn VmBackend>,
    image_store: Option<Arc<ImageStore>>,
    config: VmManagerConfig,
    account_locks: StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    vms: Arc<StdMutex<HashMap<String, ManagedAccountVm>>>,
    retained_unconfirmed: Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
    in_flight_handles: Arc<StdMutex<InFlightHandlesMap>>,
    pending_acquires: Arc<StdMutex<HashMap<u64, tokio::sync::watch::Receiver<bool>>>>,
    next_acquire_id: std::sync::atomic::AtomicU64,
}

impl VmManager {
    pub fn new(backend: Arc<dyn VmBackend>, config: VmManagerConfig) -> Self {
        Self {
            backend,
            image_store: None,
            config,
            account_locks: StdMutex::new(HashMap::new()),
            vms: Arc::new(StdMutex::new(HashMap::new())),
            retained_unconfirmed: Arc::new(StdMutex::new(HashMap::new())),
            in_flight_handles: Arc::new(StdMutex::new(HashMap::new())),
            pending_acquires: Arc::new(StdMutex::new(HashMap::new())),
            next_acquire_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub fn with_image_store(mut self, image_store: Arc<ImageStore>) -> Self {
        self.image_store = Some(image_store);
        self
    }

    pub fn backend(&self) -> &Arc<dyn VmBackend> {
        &self.backend
    }

    /// Returns `true` if any live, in-flight, or retained VM currently holds
    /// an unresolved projection drain/recovery or explicit unpreserved-data
    /// shutdown refusal (must NOT be escalated to forced termination!).
    pub fn has_unresolved_projection(&self) -> bool {
        if self
            .vms
            .lock()
            .expect("vms lock poisoned")
            .values()
            .any(|v| {
                v.transport.projection_unresolved()
                    || v.transport.unpreserved_data_refusal().is_some()
            })
        {
            return true;
        }
        if self
            .in_flight_handles
            .lock()
            .expect("in_flight_handles lock poisoned")
            .values()
            .any(|(_, tr)| {
                tr.as_ref().is_some_and(|t| {
                    t.projection_unresolved() || t.unpreserved_data_refusal().is_some()
                })
            })
        {
            return true;
        }
        self.retained_unconfirmed
            .lock()
            .expect("retained_unconfirmed lock poisoned")
            .values()
            .any(|r| r.protected_unpreserved_reason.is_some())
    }

    /// Number of VMs whose termination has not yet been confirmed and whose
    /// `HomeDiskLock` + `ImagePin` remain defensively held.
    pub fn retained_unconfirmed_count(&self) -> usize {
        self.retained_unconfirmed
            .lock()
            .expect("retained_unconfirmed lock poisoned")
            .len()
    }

    fn account_lock(&self, account_key: &str) -> Arc<AsyncMutex<()>> {
        let mut guard = self
            .account_locks
            .lock()
            .expect("account_locks mutex poisoned");
        Arc::clone(
            guard
                .entry(account_key.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    /// Acquires a unique session on the shared Micro-VM for `spec.account_key`.
    ///
    /// - Reuses an already-running VM for `spec.account_key` without rebooting.
    /// - If a cached VM's transport is closed, explicitly retires/terminates that
    ///   stale VM entry under the account lock before cold-booting a replacement.
    /// - Executes boot (`ensure_vm` + `open_transport`) inside a cancellation-safe
    ///   supervisor task that holds `HomeDiskLock` and `ImagePin` until VM
    ///   termination is confirmed if the caller cancels mid-boot or open fails.
    pub async fn acquire_session(
        &self,
        spec: &AccountVmSpec,
        session_label: impl Into<String>,
    ) -> Result<VmSessionLease, VmError> {
        spec.validate()?;
        let acct_lock = self.account_lock(&spec.account_key);
        let acct_guard = acct_lock.lock_owned().await;

        let session_id = format!("sess-{}", Uuid::new_v4());
        let label = session_label.into();

        let (mut reply_tx, reply_rx) =
            tokio::sync::oneshot::channel::<Result<VmSessionLease, VmError>>();

        let backend = Arc::clone(&self.backend);
        let image_store = self.image_store.clone();
        let vms = Arc::clone(&self.vms);
        let retained = Arc::clone(&self.retained_unconfirmed);
        let config = self.config.clone();
        let spec_owned = spec.clone();

        let acquire_id = self
            .next_acquire_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        let pending_acquires = Arc::clone(&self.pending_acquires);
        {
            pending_acquires
                .lock()
                .expect("pending_acquires lock poisoned")
                .insert(acquire_id, done_rx);
        }
        struct PendingAcquireGuard {
            id: u64,
            map: Arc<StdMutex<HashMap<u64, tokio::sync::watch::Receiver<bool>>>>,
            done_tx: tokio::sync::watch::Sender<bool>,
        }
        impl Drop for PendingAcquireGuard {
            fn drop(&mut self) {
                let _ = self.done_tx.send(true);
                self.map
                    .lock()
                    .expect("pending_acquires lock poisoned")
                    .remove(&self.id);
            }
        }
        let pending_guard = PendingAcquireGuard {
            id: acquire_id,
            map: pending_acquires,
            done_tx,
        };

        tokio::spawn(async move {
            let _pending_guard = pending_guard;
            let _acct_guard = acct_guard;

            if reply_tx.is_closed() {
                return;
            }

            // Fast path: reuse existing live VM when its regional profile matches;
            // retire idle VMs with a mismatched regional profile (or closed transport);
            // fail closed if an active session holds a conflicting regional profile.
            let stale_entry = {
                let mut map = vms.lock().expect("vms lock poisoned");
                let existing_state = map.get(&spec_owned.account_key).map(|entry| {
                    (
                        !entry.transport.is_closed(),
                        entry.regional_profile == spec_owned.regional_profile,
                        entry.sessions.is_empty(),
                        entry.regional_profile.clone(),
                    )
                });
                match existing_state {
                    Some((true, true, _, _)) => {
                        let entry = map
                            .get_mut(&spec_owned.account_key)
                            .expect("checked entry exists");
                        entry.idle_since = None;
                        entry.sessions.insert(
                            session_id.clone(),
                            ActiveSessionInfo {
                                session_id: session_id.clone(),
                                label,
                                started_at: Instant::now(),
                            },
                        );
                        let lease = VmSessionLease {
                            account_key: spec_owned.account_key.clone(),
                            session_id: session_id.clone(),
                            handle: entry.handle.clone(),
                            transport: entry.transport.clone(),
                        };
                        drop(map);
                        if reply_tx.send(Ok(lease)).is_err() {
                            release_session_in_map(&vms, &spec_owned.account_key, &session_id);
                        }
                        return;
                    }
                    Some((true, false, false, existing_profile)) => {
                        drop(map);
                        let _ = reply_tx.send(Err(VmError::InvalidConfig(format!(
                            "account '{}' already has an active Micro-VM bound to regional profile {:?}; cannot launch conflicting regional profile {:?} concurrently",
                            spec_owned.account_key, existing_profile, spec_owned.regional_profile
                        ))));
                        return;
                    }
                    Some(_) => map.remove(&spec_owned.account_key),
                    None => None,
                }
            };

            // Explicitly retire/terminate stale cached VM BEFORE cold-booting replacement
            // so `HomeDiskLock` and `ImagePin` never collide.
            if let Some(stale) = stale_entry
                && let Err(err) = teardown_entry_owned(
                    Arc::clone(&backend),
                    stale,
                    false,
                    config.shutdown_grace,
                    Arc::clone(&retained),
                )
                .await
            {
                let _ = reply_tx.send(Err(err));
                return;
            }

            // Retry clearing any previously retained unconfirmed VM for this account before boot.
            if let Err(err) =
                retry_retained_for_account(&backend, &retained, &spec_owned.account_key).await
            {
                let _ = reply_tx.send(Err(err));
                return;
            }

            if reply_tx.is_closed() {
                return;
            }

            // Cold path: lock home.img single-writer (retrying up to
            // `home_lock_wait_timeout` if another local Berth process holds it)
            // and pin image generation ref.
            let lock_deadline = Instant::now() + config.home_lock_wait_timeout;
            let home_lock = loop {
                if reply_tx.is_closed() {
                    return;
                }
                match HomeDiskLock::acquire(&spec_owned.layers.home_disk_path) {
                    Ok(lock) => {
                        if reply_tx.is_closed() {
                            drop(lock);
                            return;
                        }
                        break lock;
                    }
                    Err(VmError::LockConflict(_))
                        if !config.home_lock_wait_timeout.is_zero()
                            && Instant::now() < lock_deadline =>
                    {
                        let rem = lock_deadline.saturating_duration_since(Instant::now());
                        tokio::select! {
                            biased;
                            _ = reply_tx.closed() => return,
                            _ = tokio::time::sleep(rem.min(Duration::from_millis(150))) => {}
                        }
                    }
                    Err(VmError::LockConflict(msg)) => {
                        let actionable = format!(
                            "{msg}. Another active Berth session is using account `{}` — wait for it to finish or select another account with `--account`.",
                            spec_owned.account_key
                        );
                        let _ = reply_tx.send(Err(VmError::LockConflict(actionable)));
                        return;
                    }
                    Err(err) => {
                        let _ = reply_tx.send(Err(err));
                        return;
                    }
                }
            };
            let image_pin = match image_store.as_ref() {
                Some(store) => {
                    match ImagePin::acquire(store, &spec_owned.vm_id, &spec_owned.generation_id) {
                        Ok(pin) => Some(pin),
                        Err(err) => {
                            drop(home_lock);
                            let _ = reply_tx.send(Err(err));
                            return;
                        }
                    }
                }
                None => None,
            };
            if reply_tx.is_closed() {
                let resources = VmResourceLease::new(home_lock, image_pin, None);
                resources.release_confirmed();
                return;
            }
            let mut ensure_spec = spec_owned.clone();
            let mut disposable_root_path: Option<PathBuf> = None;

            // For direct-boot `ext4` base images (no initrd), clone the immutable
            // Ed25519+SHA256-verified golden base image into a disposable per-VM
            // writable copy under `HomeDiskLock` so `/` boots genuine `ext4 rw`
            // while resetting cleanly on shutdown. Direct boot has no initrd
            // dm-verity mapper, so omit any unused `base_verity_path` sidecar.
            if ensure_spec.layers.effective_base_fs_format() == "ext4"
                && ensure_spec.layers.initrd_path.is_none()
                && ensure_spec.layers.base_layer_path.is_file()
            {
                let golden_src = ensure_spec.layers.base_layer_path.clone();
                let home_disk = ensure_spec.layers.home_disk_path.clone();
                match tokio::task::spawn_blocking(move || {
                    prepare_disposable_ext4_root_clone(&golden_src, &home_disk)
                })
                .await
                {
                    Ok(Ok(clone_path)) => {
                        ensure_spec.layers.base_layer_path = clone_path.clone();
                        ensure_spec.layers.base_writable = true;
                        ensure_spec.layers.base_verity_path = None;
                        ensure_spec.layers.agents_verity_path = None;
                        disposable_root_path = Some(clone_path);
                    }
                    Ok(Err(err)) => {
                        let resources = VmResourceLease::new(home_lock, image_pin, None);
                        resources.release_confirmed();
                        let _ = reply_tx.send(Err(err));
                        return;
                    }
                    Err(join_err) => {
                        let resources = VmResourceLease::new(home_lock, image_pin, None);
                        resources.release_confirmed();
                        let _ = reply_tx.send(Err(VmError::Backend {
                            backend: backend.name(),
                            message: format!("disposable rootfs clone task failed: {join_err}"),
                        }));
                        return;
                    }
                }
            }

            let resources = VmResourceLease::new(home_lock, image_pin, disposable_root_path);

            // Boot VM on blocking pool while holding `resources` + `_acct_guard` in this
            // detached supervisor task (immune to caller future cancellation!).
            let ensure_backend = Arc::clone(&backend);
            let ensure_join =
                tokio::task::spawn_blocking(move || ensure_backend.ensure_vm(&ensure_spec)).await;
            let handle = match ensure_join {
                Ok(Ok(h)) => h,
                Ok(Err(err)) => {
                    reconcile_failed_ensure_resources(
                        &backend,
                        &spec_owned,
                        &err,
                        resources,
                        &retained,
                    )
                    .await;
                    let _ = reply_tx.send(Err(err));
                    return;
                }
                Err(join_err) => {
                    let err = VmError::Backend {
                        backend: backend.name(),
                        message: format!("ensure_vm task failed: {join_err}"),
                    };
                    reconcile_failed_ensure_resources(
                        &backend,
                        &spec_owned,
                        &err,
                        resources,
                        &retained,
                    )
                    .await;
                    let _ = reply_tx.send(Err(err));
                    return;
                }
            };

            // If caller cancelled while ensure_vm was in flight, force-kill and confirm
            // termination BEFORE releasing HomeDiskLock and ImagePin!
            if reply_tx.is_closed() {
                let _ = terminate_and_release_or_retain(
                    &backend,
                    &handle,
                    None,
                    false,
                    Duration::ZERO,
                    true,
                    resources,
                    &retained,
                )
                .await;
                return;
            }

            let open_backend = Arc::clone(&backend);
            let open_handle = handle.clone();
            let rt_handle = tokio::runtime::Handle::current();
            let open_join = tokio::task::spawn_blocking(move || {
                let _enter = rt_handle.enter();
                open_backend.open_transport(&open_handle)
            })
            .await;
            let transport = match open_join {
                Ok(Ok(t)) => t,
                Ok(Err(err)) => {
                    let _ = terminate_and_release_or_retain(
                        &backend,
                        &handle,
                        None,
                        false,
                        Duration::ZERO,
                        true,
                        resources,
                        &retained,
                    )
                    .await;
                    let _ = reply_tx.send(Err(err));
                    return;
                }
                Err(join_err) => {
                    let _ = terminate_and_release_or_retain(
                        &backend,
                        &handle,
                        None,
                        false,
                        Duration::ZERO,
                        true,
                        resources,
                        &retained,
                    )
                    .await;
                    let _ = reply_tx.send(Err(VmError::Backend {
                        backend: backend.name(),
                        message: format!("open_transport task failed: {join_err}"),
                    }));
                    return;
                }
            };

            if reply_tx.is_closed() {
                let _ = terminate_and_release_or_retain(
                    &backend,
                    &handle,
                    Some(&transport),
                    false,
                    Duration::ZERO,
                    true,
                    resources,
                    &retained,
                )
                .await;
                return;
            }

            let idle_timeout = if spec_owned.idle_timeout.is_zero() {
                config.default_idle_timeout
            } else {
                spec_owned.idle_timeout
            };

            let mut sessions = BTreeMap::new();
            sessions.insert(
                session_id.clone(),
                ActiveSessionInfo {
                    session_id: session_id.clone(),
                    label,
                    started_at: Instant::now(),
                },
            );

            let lease = VmSessionLease {
                account_key: spec_owned.account_key.clone(),
                session_id: session_id.clone(),
                handle: handle.clone(),
                transport: transport.clone(),
            };

            vms.lock().expect("vms lock poisoned").insert(
                spec_owned.account_key.clone(),
                ManagedAccountVm {
                    handle: handle.clone(),
                    transport,
                    regional_profile: spec_owned.regional_profile.clone(),
                    sessions,
                    idle_since: None,
                    idle_timeout,
                    resources,
                },
            );

            // If caller dropped receiver in the narrow window after is_closed(),
            // remove and terminate the newly booted VM cleanly before releasing resources.
            if reply_tx.send(Ok(lease)).is_err() {
                let maybe_entry = vms
                    .lock()
                    .expect("vms lock poisoned")
                    .remove(&spec_owned.account_key);
                if let Some(entry) = maybe_entry {
                    let _ = teardown_entry_owned(
                        Arc::clone(&backend),
                        entry,
                        false,
                        Duration::ZERO,
                        Arc::clone(&retained),
                    )
                    .await;
                }
            }
        });

        reply_rx.await.map_err(|_| VmError::Backend {
            backend: self.backend.name(),
            message: "VM boot supervisor terminated unexpectedly".into(),
        })?
    }

    /// Releases an active session from its account VM.
    ///
    /// When the final session disconnects, marks the VM idle so
    /// [`reap_idle_vms`](Self::reap_idle_vms) will gracefully shut it down with
    /// `fstrim` after `idle_timeout` elapses.
    pub async fn release_session(&self, account_key: &str, session_id: &str) -> bool {
        let acct_lock = self.account_lock(account_key);
        let _acct_guard = acct_lock.lock().await;
        release_session_in_map(&self.vms, account_key, session_id)
    }

    /// Synchronously releases an active session (cancellation-safe for `Drop` guards).
    pub fn release_session_sync(&self, account_key: &str, session_id: &str) -> bool {
        release_session_in_map(&self.vms, account_key, session_id)
    }

    /// Returns snapshots of all currently running account VMs.
    pub fn list_active_vms(&self) -> Vec<ManagedVmSnapshot> {
        let vms = self.vms.lock().expect("vms lock poisoned");
        vms.iter()
            .map(|(acct, entry)| ManagedVmSnapshot {
                account_key: acct.clone(),
                handle: entry.handle.clone(),
                active_session_ids: entry.sessions.keys().cloned().collect(),
                idle_since: entry.idle_since,
                idle_timeout: entry.idle_timeout,
            })
            .collect()
    }

    /// Scans all managed VMs and gracefully shuts down any VM that has had zero
    /// active sessions for at least its `idle_timeout`, issuing `fstrim: true`.
    ///
    /// Returns the list of `account_key`s shut down in this pass.
    pub async fn reap_idle_vms(&self) -> Result<Vec<String>, VmError> {
        let candidates: Vec<String> = {
            let vms = self.vms.lock().expect("vms lock poisoned");
            let now = Instant::now();
            vms.iter()
                .filter_map(|(acct, entry)| {
                    if entry.sessions.is_empty()
                        && let Some(since) = entry.idle_since
                        && now.saturating_duration_since(since) >= entry.idle_timeout
                    {
                        return Some(acct.clone());
                    }
                    None
                })
                .collect()
        };

        let mut reaped = Vec::new();
        for acct in candidates {
            let acct_lock = self.account_lock(&acct);
            let acct_guard = acct_lock.lock_owned().await;

            // Re-verify under per-account lock that no new session raced in.
            let should_reap = {
                let vms = self.vms.lock().expect("vms lock poisoned");
                vms.get(&acct).is_some_and(|entry| {
                    entry.sessions.is_empty()
                        && entry
                            .idle_since
                            .is_some_and(|s| s.elapsed() >= entry.idle_timeout)
                })
            };
            if !should_reap {
                continue;
            }

            let entry = {
                let mut vms = self.vms.lock().expect("vms lock poisoned");
                vms.remove(&acct)
            };
            if let Some(entry) = entry {
                self.teardown_vm_entry_supervised(
                    entry,
                    self.config.fstrim_on_idle_shutdown,
                    acct_guard,
                )
                .await?;
                reaped.push(acct);
            }
        }
        Ok(reaped)
    }

    /// Spawns a background idle-reaper task polling every `poll_interval`.
    pub fn spawn_idle_reaper(
        self: &Arc<Self>,
        poll_interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval.max(Duration::from_millis(10)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let _ = manager.reap_idle_vms().await;
            }
        })
    }

    /// Explicitly shuts down the Micro-VM for `account_key`.
    pub async fn shutdown_account(&self, account_key: &str, fstrim: bool) -> Result<bool, VmError> {
        let acct_lock = self.account_lock(account_key);
        let acct_guard = acct_lock.lock_owned().await;

        let entry = {
            let mut vms = self.vms.lock().expect("vms lock poisoned");
            vms.remove(account_key)
        };
        if let Some(entry) = entry {
            self.teardown_vm_entry_supervised(entry, fstrim, acct_guard)
                .await?;
            Ok(true)
        } else {
            let cleared =
                retry_retained_for_account(&self.backend, &self.retained_unconfirmed, account_key)
                    .await?;
            drop(acct_guard);
            Ok(cleared)
        }
    }

    async fn drain_pending_acquires(&self) {
        // Clone watch receivers without removing entries so an outer timeout
        // cancelling `shutdown_all` leaves unfinished acquires visible to
        // subsequent `force_shutdown_all`.
        let receivers: Vec<tokio::sync::watch::Receiver<bool>> = {
            self.pending_acquires
                .lock()
                .expect("pending_acquires lock poisoned")
                .values()
                .cloned()
                .collect()
        };
        for mut rx in receivers {
            if !*rx.borrow() {
                let _ = rx.wait_for(|done| *done).await;
            }
        }
    }

    /// Shuts down every running Micro-VM managed by this instance.
    pub async fn shutdown_all(&self, fstrim: bool) -> Result<usize, VmError> {
        self.drain_pending_acquires().await;
        let mut accounts: Vec<String> = {
            self.vms
                .lock()
                .expect("vms lock poisoned")
                .keys()
                .cloned()
                .collect()
        };
        {
            let retained = self
                .retained_unconfirmed
                .lock()
                .expect("retained_unconfirmed lock poisoned");
            for item in retained.values() {
                if !accounts.contains(&item.account_key) {
                    accounts.push(item.account_key.clone());
                }
            }
        }
        let mut count = 0usize;
        for acct in accounts {
            if self.shutdown_account(&acct, fstrim).await? {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Escalates forced termination (`force_kill`) across every registered,
    /// retained, and in-flight-teardown Micro-VM so an outer graceful timeout
    /// never strands a live VM or holds locks indefinitely.
    pub async fn force_shutdown_all(&self) -> Result<usize, VmError> {
        let mut count = 0usize;
        let mut first_err: Option<VmError> = None;
        let in_flight: Vec<(VmHandle, Option<GuestTransport>)> = self
            .in_flight_handles
            .lock()
            .expect("in_flight_handles lock poisoned")
            .values()
            .cloned()
            .collect();
        for (handle, opt_transport) in in_flight {
            if let Some(ref tr) = opt_transport {
                if let Some(reason) = tr.unpreserved_data_refusal() {
                    if first_err.is_none() {
                        first_err = Some(VmError::SessionSync(format!(
                            "refusing force_kill for VM '{}' while unpreserved session data remains in volatile guest tmpfs ({reason})",
                            handle.vm_id
                        )));
                    }
                    continue;
                }
                if tr.projection_unresolved() {
                    if first_err.is_none() {
                        first_err = Some(VmError::SessionSync(format!(
                            "refusing force_kill for VM '{}' while session projection drain/recovery is still unresolved",
                            handle.vm_id
                        )));
                    }
                    continue;
                }
            }
            let b = Arc::clone(&self.backend);
            match tokio::task::spawn_blocking(move || b.force_kill(&handle)).await {
                Ok(Ok(())) => count += 1,
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(join_err) => {
                    if first_err.is_none() {
                        first_err = Some(VmError::Backend {
                            backend: self.backend.name(),
                            message: format!("in-flight force_kill task failed: {join_err}"),
                        });
                    }
                }
            }
        }
        self.drain_pending_acquires().await;
        let remaining_accounts: Vec<String> = {
            let mut accounts: Vec<String> = self
                .vms
                .lock()
                .expect("vms lock poisoned")
                .keys()
                .cloned()
                .collect();
            for item in self
                .retained_unconfirmed
                .lock()
                .expect("retained_unconfirmed lock poisoned")
                .values()
            {
                if !accounts.contains(&item.account_key) {
                    accounts.push(item.account_key.clone());
                }
            }
            accounts
        };
        for acct in remaining_accounts {
            let acct_lock = self.account_lock(&acct);
            let acct_guard = acct_lock.lock_owned().await;
            let entry = {
                let mut vms = self.vms.lock().expect("vms lock poisoned");
                vms.remove(&acct)
            };
            if let Some(entry) = entry {
                let vm_id = entry.handle.vm_id.clone();
                self.in_flight_handles
                    .lock()
                    .expect("in_flight_handles lock poisoned")
                    .insert(
                        vm_id.clone(),
                        (entry.handle.clone(), Some(entry.transport.clone())),
                    );
                let res = terminate_and_release_or_retain(
                    &self.backend,
                    &entry.handle,
                    Some(&entry.transport),
                    false,
                    Duration::ZERO,
                    true,
                    entry.resources,
                    &self.retained_unconfirmed,
                )
                .await;
                self.in_flight_handles
                    .lock()
                    .expect("in_flight_handles lock poisoned")
                    .remove(&vm_id);
                drop(acct_guard);
                match res {
                    Ok(()) => count += 1,
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            } else {
                let cleared =
                    retry_retained_for_account(&self.backend, &self.retained_unconfirmed, &acct)
                        .await;
                drop(acct_guard);
                match cleared {
                    Ok(true) => count += 1,
                    Ok(false) => {}
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(count)
    }

    async fn teardown_vm_entry_supervised(
        &self,
        entry: ManagedAccountVm,
        fstrim: bool,
        acct_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(), VmError> {
        let backend = Arc::clone(&self.backend);
        let retained = Arc::clone(&self.retained_unconfirmed);
        let in_flight = Arc::clone(&self.in_flight_handles);
        let grace = self.config.shutdown_grace;
        let vm_id = entry.handle.vm_id.clone();
        in_flight
            .lock()
            .expect("in_flight_handles lock poisoned")
            .insert(
                vm_id.clone(),
                (entry.handle.clone(), Some(entry.transport.clone())),
            );

        // Cancellation-safe detached teardown supervisor: even if the caller drops
        // this future mid-shutdown, the supervisor holds `acct_guard`, `HomeDiskLock`,
        // and `ImagePin` until termination is confirmed (or retained on failure).
        let handle = tokio::spawn(async move {
            let _acct_guard = acct_guard;
            let res = teardown_entry_owned(backend, entry, fstrim, grace, retained).await;
            in_flight
                .lock()
                .expect("in_flight_handles lock poisoned")
                .remove(&vm_id);
            res
        });

        handle.await.map_err(|e| VmError::Backend {
            backend: self.backend.name(),
            message: format!("VM teardown supervisor failed: {e}"),
        })?
    }
}

fn release_session_in_map(
    vms: &Arc<StdMutex<HashMap<String, ManagedAccountVm>>>,
    account_key: &str,
    session_id: &str,
) -> bool {
    let mut map = vms.lock().expect("vms lock poisoned");
    let Some(entry) = map.get_mut(account_key) else {
        return false;
    };
    let removed = entry.sessions.remove(session_id).is_some();
    if entry.sessions.is_empty() && entry.idle_since.is_none() {
        entry.idle_since = Some(Instant::now());
    }
    removed
}

async fn terminate_vm_confirmed(
    backend: &Arc<dyn VmBackend>,
    handle: &VmHandle,
    transport: Option<&GuestTransport>,
    fstrim: bool,
    grace: Duration,
    force_only: bool,
) -> Result<(), VmError> {
    if let Some(tr) = transport {
        if let Some(reason) = tr.unpreserved_data_refusal() {
            return Err(VmError::SessionSync(format!(
                "refusing to terminate VM '{}' while unpreserved session data remains in volatile guest tmpfs ({reason}); VM kept alive for manual recovery",
                handle.vm_id
            )));
        }
        if force_only && tr.projection_unresolved() && !tr.shutdown_confirmed_ready() {
            return Err(VmError::SessionSync(format!(
                "refusing force_kill for VM '{}' while session projection drain/recovery is unresolved; VM kept alive to protect volatile tmpfs",
                handle.vm_id
            )));
        }
    }
    if let Some(tr) = transport
        && !tr.is_closed()
    {
        if !force_only {
            // Coordinate deadlines so host wait ALWAYS outlasts guest session
            // draining (6s) + phantom reaper barrier (13s) + recovery I/O
            // + fstrim + /home/dev unmount + explicit `__shutdown_ready__`.
            let unresolved_proj = tr.projection_unresolved() && !tr.shutdown_confirmed_ready();
            let guest_grace = grace.min(Duration::from_secs(6));
            let grace_ms = u64::try_from(guest_grace.as_millis()).unwrap_or(u64::MAX);
            let notify_timeout = guest_grace.min(Duration::from_secs(2));
            let sent = tokio::time::timeout(
                notify_timeout,
                tr.send_control(ControlMessage::Shutdown { grace_ms, fstrim }),
            )
            .await
            .is_ok_and(|res| res.is_ok());
            if sent {
                let drain_wait = if unresolved_proj {
                    if backend.name() == "fake" {
                        guest_grace.min(Duration::from_millis(500))
                    } else {
                        guest_grace.saturating_add(Duration::from_secs(24))
                    }
                } else if backend.name() == "fake" {
                    guest_grace.min(Duration::from_millis(150))
                } else {
                    guest_grace.saturating_add(Duration::from_secs(3))
                };
                if unresolved_proj {
                    // Require EXPLICIT affirmative `__shutdown_ready__` confirmation!
                    // Unexpected EOF, transport error, refusal, or timeout ALL fail closed!
                    match tr.wait_for_shutdown_confirmed_or_refused(drain_wait).await {
                        Ok(()) => {
                            let post_confirm_wait = if backend.name() == "fake" {
                                Duration::from_millis(150)
                            } else {
                                Duration::from_secs(3)
                            };
                            let _ = tr.wait_for_closed(post_confirm_wait).await;
                        }
                        Err(reason) => {
                            return Err(VmError::SessionSync(format!(
                                "refusing to terminate VM '{}' while session projection recovery is unresolved ({reason}); VM kept alive to protect volatile tmpfs",
                                handle.vm_id
                            )));
                        }
                    }
                } else {
                    match tr.wait_for_closed_or_shutdown_refused(drain_wait).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                vm_id = %handle.vm_id,
                                wait_ms = drain_wait.as_millis() as u64,
                                "guest did not close control transport before shutdown drain deadline; closing transport"
                            );
                        }
                        Err(reason) => {
                            return Err(VmError::SessionSync(format!(
                                "guest refused Shutdown for VM '{}' to protect unpreserved volatile session data ({reason}); VM kept alive for manual recovery",
                                handle.vm_id
                            )));
                        }
                    }
                }
            } else if unresolved_proj {
                return Err(VmError::SessionSync(format!(
                    "failed delivering Shutdown to VM '{}' while session projection recovery is unresolved; keeping VM alive to protect volatile tmpfs",
                    handle.vm_id
                )));
            }
        }
        tr.close().await;
    }

    // Ironclad final invariant immediately before ANY backend shutdown or
    // force_kill: independently of transport closure races, unresolved
    // projections REQUIRE explicit guest `__shutdown_ready__` confirmation!
    if let Some(tr) = transport
        && (tr.unpreserved_data_refusal().is_some()
            || (tr.projection_unresolved() && !tr.shutdown_confirmed_ready()))
    {
        return Err(VmError::SessionSync(format!(
            "refusing backend termination of VM '{}' because unresolved session projection has not received explicit guest shutdown confirmation; VM kept alive to protect volatile tmpfs",
            handle.vm_id
        )));
    }

    let mut graceful_err: Option<VmError> = None;
    if !force_only {
        let b = Arc::clone(backend);
        let h = handle.clone();
        match tokio::task::spawn_blocking(move || b.shutdown_graceful(&h, fstrim, grace)).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => {
                tracing::warn!(
                    vm_id = %handle.vm_id,
                    error = %err,
                    "graceful VM shutdown failed; escalating to force_kill before releasing locks"
                );
                graceful_err = Some(err);
            }
            Err(join_err) => {
                graceful_err = Some(VmError::Backend {
                    backend: backend.name(),
                    message: format!("shutdown_graceful task failed: {join_err}"),
                });
            }
        }
    }

    let b = Arc::clone(backend);
    let h = handle.clone();
    match tokio::task::spawn_blocking(move || b.force_kill(&h)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(kill_err)) => {
            if let Some(g_err) = graceful_err {
                Err(VmError::Backend {
                    backend: backend.name(),
                    message: format!(
                        "graceful shutdown failed ({g_err}) and force_kill failed ({kill_err}); retaining home disk lock and image pin"
                    ),
                })
            } else {
                Err(kill_err)
            }
        }
        Err(join_err) => Err(VmError::Backend {
            backend: backend.name(),
            message: format!(
                "force_kill task failed ({join_err}); retaining home disk lock and image pin"
            ),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn terminate_and_release_or_retain(
    backend: &Arc<dyn VmBackend>,
    handle: &VmHandle,
    transport: Option<&GuestTransport>,
    fstrim: bool,
    grace: Duration,
    force_only: bool,
    resources: VmResourceLease,
    retained: &Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
) -> Result<(), VmError> {
    match terminate_vm_confirmed(backend, handle, transport, fstrim, grace, force_only).await {
        Ok(()) => {
            resources.release_confirmed();
            Ok(())
        }
        Err(err) => {
            let protected_unpreserved_reason = match &err {
                VmError::SessionSync(msg) => Some(msg.clone()),
                _ => None,
            };
            retained
                .lock()
                .expect("retained_unconfirmed lock poisoned")
                .insert(
                    handle.vm_id.clone(),
                    RetainedUnconfirmedVm {
                        account_key: handle.account_key.clone(),
                        handle: handle.clone(),
                        resources,
                        protected_unpreserved_reason,
                    },
                );
            Err(err)
        }
    }
}

async fn teardown_entry_owned(
    backend: Arc<dyn VmBackend>,
    entry: ManagedAccountVm,
    fstrim: bool,
    grace: Duration,
    retained: Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
) -> Result<(), VmError> {
    terminate_and_release_or_retain(
        &backend,
        &entry.handle,
        Some(&entry.transport),
        fstrim,
        grace,
        false,
        entry.resources,
        &retained,
    )
    .await
}

/// Reconciles `VmResourceLease` after `backend.ensure_vm()` returns an error.
///
/// Only releases `HomeDiskLock`, `ImagePin`, and disposable rootfs clone once
/// backend state confirms no VM for `spec.vm_id` is still running (or after
/// `force_kill` succeeds). If an RPC timed out after creation and the backend
/// cannot confirm non-existence, retains ownership defensively in `retained`.
async fn reconcile_failed_ensure_resources(
    backend: &Arc<dyn VmBackend>,
    spec: &AccountVmSpec,
    ensure_err: &VmError,
    resources: VmResourceLease,
    retained: &Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
) {
    if matches!(
        ensure_err,
        VmError::InvalidConfig(_)
            | VmError::HostUnsupported { .. }
            | VmError::LockConflict(_)
            | VmError::ImageStore(_)
            | VmError::VerificationFailed(_)
    ) {
        resources.release_confirmed();
        return;
    }

    let synthetic_handle = VmHandle {
        vm_id: spec.vm_id.clone(),
        account_key: spec.account_key.clone(),
        backend_name: backend.name().to_string(),
        generation_id: spec.generation_id.clone(),
        runtime_id: spec.vm_id.clone(),
        control_endpoint: String::new(),
        vsock_cid: spec.vsock_cid,
        vsock_port: spec.vsock_port,
        pid: None,
        created_at_unix: chrono::Utc::now().timestamp(),
    };
    let _ = terminate_and_release_or_retain(
        backend,
        &synthetic_handle,
        None,
        false,
        Duration::ZERO,
        true,
        resources,
        retained,
    )
    .await;
}

async fn retry_retained_for_account(
    backend: &Arc<dyn VmBackend>,
    retained: &Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
    account_key: &str,
) -> Result<bool, VmError> {
    let items: Vec<RetainedUnconfirmedVm> = {
        let mut guard = retained.lock().expect("retained_unconfirmed lock poisoned");
        let keys: Vec<String> = guard
            .iter()
            .filter(|(_, v)| v.account_key == account_key)
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
    };

    if items.is_empty() {
        return Ok(false);
    }

    let mut first_err: Option<VmError> = None;
    for item in items {
        if let Some(ref reason) = item.protected_unpreserved_reason {
            let reason_owned = reason.clone();
            retained
                .lock()
                .expect("retained_unconfirmed lock poisoned")
                .insert(item.handle.vm_id.clone(), item);
            if first_err.is_none() {
                first_err = Some(VmError::SessionSync(reason_owned));
            }
            continue;
        }
        if let Err(err) = terminate_and_release_or_retain(
            backend,
            &item.handle,
            None,
            false,
            Duration::ZERO,
            true,
            item.resources,
            retained,
        )
        .await
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }

    if let Some(err) = first_err {
        Err(err)
    } else {
        Ok(true)
    }
}
