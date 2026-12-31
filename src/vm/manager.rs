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

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use berth_protocol::ControlMessage;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::vm::backend::{
    AccountVmSpec, DEFAULT_IDLE_SHUTDOWN_TIMEOUT, DEFAULT_SHUTDOWN_GRACE, RegionalProfile,
    ShutdownOutcome, VmBackend, VmError, VmHandle,
};
use crate::vm::image_store::ImageStore;
use crate::vm::transport::{GuestTransport, ShutdownWaitError};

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

/// Single-writer exclusive or multi-session shared lock guard for an account's
/// `home.img` disk (or `<home_disk>.session.lock` when a persistent host daemon
/// owns `<home_disk>.lock` / `home.vhdx` for the VM's full lifetime).
pub struct HomeDiskLock {
    lock_path: PathBuf,
    home_disk_path: PathBuf,
    owner_token: Option<String>,
    shared: bool,
    released: bool,
    file: File,
}

impl HomeDiskLock {
    pub fn acquire(home_disk_path: &Path) -> Result<Self, VmError> {
        let lock_path = lock_path_for_home_disk(home_disk_path);
        Self::acquire_at(lock_path, home_disk_path, None)
    }

    /// Acquires the CLI-session exclusivity lock (`<home_disk>.session.lock`)
    /// and writes a fresh random owner token into the lock file so the
    /// persistent Unix host daemon distinguishes this caller from other sessions.
    pub fn acquire_session(home_disk_path: &Path) -> Result<Self, VmError> {
        let lock_path = session_lock_path_for_home_disk(home_disk_path);
        let token = Uuid::new_v4().simple().to_string();
        Self::acquire_at(lock_path, home_disk_path, Some(token))
    }

    /// Acquires a shared CLI-session lock (`<home_disk>.session.lock`) for
    /// `multi_session` hosts so multiple concurrent sibling CLI processes on
    /// the same account coexist cleanly while blocking exclusive `berth vm stop`
    /// and direct-backend launches.
    pub fn acquire_session_shared(home_disk_path: &Path) -> Result<Self, VmError> {
        let lock_path = session_lock_path_for_home_disk(home_disk_path);
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        {
            let mut active = in_process_disk_locks()
                .lock()
                .expect("home disk lock table poisoned");
            match active.get_mut(&lock_path) {
                Some(InProcessLockMode::Exclusive) => {
                    return Err(VmError::LockConflict(format!(
                        "home disk '{}' is exclusively locked by another active VM/session",
                        home_disk_path.display()
                    )));
                }
                Some(InProcessLockMode::Shared(count)) => {
                    *count += 1;
                }
                None => {
                    active.insert(lock_path.clone(), InProcessLockMode::Shared(1));
                }
            }
        }

        let file_res = (|| -> Result<File, VmError> {
            let mut opts = OpenOptions::new();
            opts.create(true).read(true).write(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(&lock_path)?;
            file.try_lock_shared().map_err(|_| {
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
                home_disk_path: home_disk_path.to_path_buf(),
                owner_token: None,
                shared: true,
                released: false,
                file,
            }),
            Err(err) => {
                release_in_process_shared_lock(&lock_path);
                Err(err)
            }
        }
    }

    pub fn is_shared(&self) -> bool {
        self.shared
    }

    pub fn has_exclusive_lock(&self) -> bool {
        !self.shared && !self.released
    }

    pub fn owner_token(&self) -> Option<&str> {
        self.owner_token.as_deref()
    }

    pub fn home_disk_path(&self) -> &Path {
        &self.home_disk_path
    }

    /// Downgrades an exclusive session lock into shared mode after an exclusive
    /// drift-recycle / cold-boot transition finishes so sibling sessions can attach.
    ///
    /// Fails closed if the OS downgrade fails (including Windows unlock+relock
    /// contention) and accurately marks the lock released if OS ownership was lost
    /// so callers NEVER publish a lease or execute destructive rollback without
    /// confirmed OS locking.
    pub(crate) fn downgrade_to_shared(&mut self) -> Result<(), VmError> {
        use std::io::{Seek, SeekFrom, Write};

        if self.released {
            return Err(VmError::LockConflict(format!(
                "session lock '{}' was already released",
                self.lock_path.display()
            )));
        }
        if self.shared {
            return Ok(());
        }
        let prev_token = self.owner_token.take();
        if prev_token.is_some() {
            let _ = self.file.set_len(0);
        }
        #[cfg(windows)]
        {
            if let Err(err) = self.file.unlock() {
                if let Some(ref tok) = prev_token {
                    let _ = self.file.set_len(0);
                    let _ = self.file.seek(SeekFrom::Start(0));
                    let _ = self.file.write_all(tok.as_bytes());
                    let _ = self.file.flush();
                }
                self.owner_token = prev_token;
                return Err(VmError::Io(err));
            }
            if self.file.try_lock_shared().is_err() {
                if self.file.try_lock().is_ok() {
                    if let Some(ref tok) = prev_token {
                        let _ = self.file.set_len(0);
                        let _ = self.file.seek(SeekFrom::Start(0));
                        let _ = self.file.write_all(tok.as_bytes());
                        let _ = self.file.flush();
                    }
                    self.owner_token = prev_token;
                    return Err(VmError::LockConflict(format!(
                        "failed downgrading session lock '{}' to shared mode (restored exclusive)",
                        self.lock_path.display()
                    )));
                }
                in_process_disk_locks()
                    .lock()
                    .expect("home disk lock table poisoned")
                    .remove(&self.lock_path);
                self.released = true;
                return Err(VmError::LockConflict(format!(
                    "failed downgrading session lock '{}' to shared mode; lock acquired by concurrent peer",
                    self.lock_path.display()
                )));
            }
        }
        #[cfg(not(windows))]
        {
            if self.file.try_lock_shared().is_err() {
                // Linux `flock(LOCK_SH|LOCK_NB)` on an already-exclusive fd is NOT guaranteed
                // atomic; explicitly re-verify exclusive ownership before assuming we still own it.
                if self.file.try_lock().is_ok() {
                    if let Some(ref tok) = prev_token {
                        let _ = self.file.set_len(0);
                        let _ = self.file.seek(SeekFrom::Start(0));
                        let _ = self.file.write_all(tok.as_bytes());
                        let _ = self.file.flush();
                    }
                    self.owner_token = prev_token;
                    return Err(VmError::LockConflict(format!(
                        "failed downgrading session lock '{}' to shared mode (restored exclusive)",
                        self.lock_path.display()
                    )));
                }
                in_process_disk_locks()
                    .lock()
                    .expect("home disk lock table poisoned")
                    .remove(&self.lock_path);
                self.released = true;
                return Err(VmError::LockConflict(format!(
                    "failed downgrading session lock '{}' to shared mode; lock lost to concurrent peer",
                    self.lock_path.display()
                )));
            }
        }
        in_process_disk_locks()
            .lock()
            .expect("home disk lock table poisoned")
            .insert(self.lock_path.clone(), InProcessLockMode::Shared(1));
        self.shared = true;
        Ok(())
    }

    fn acquire_at(
        lock_path: PathBuf,
        home_disk_path: &Path,
        owner_token: Option<String>,
    ) -> Result<Self, VmError> {
        use std::io::{Seek, SeekFrom, Write};

        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        {
            let mut active = in_process_disk_locks()
                .lock()
                .expect("home disk lock table poisoned");
            if active.contains_key(&lock_path) {
                return Err(VmError::LockConflict(format!(
                    "home disk '{}' is already locked by another active VM/session",
                    home_disk_path.display()
                )));
            }
            active.insert(lock_path.clone(), InProcessLockMode::Exclusive);
        }

        let file_res = (|| -> Result<File, VmError> {
            let mut opts = OpenOptions::new();
            opts.create(true).read(true).write(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&lock_path)?;
            file.try_lock().map_err(|_| {
                VmError::LockConflict(format!(
                    "home disk '{}' is locked by another process ({})",
                    home_disk_path.display(),
                    lock_path.display()
                ))
            })?;
            if let Some(ref tok) = owner_token {
                let _ = file.set_len(0);
                let _ = file.seek(SeekFrom::Start(0));
                let _ = file.write_all(tok.as_bytes());
                let _ = file.flush();
            }
            Ok(file)
        })();

        match file_res {
            Ok(file) => Ok(Self {
                lock_path,
                home_disk_path: home_disk_path.to_path_buf(),
                owner_token,
                shared: false,
                released: false,
                file,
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
        if self.released {
            return;
        }
        if !self.shared && self.owner_token.is_some() {
            let _ = self.file.set_len(0);
        }
        // Explicitly release the OS advisory lock before closing the fd so a
        // concurrent `Command::spawn` (between fork and execve/O_CLOEXEC) in
        // another thread can never transiently keep the flock alive across an
        // immediate idle-VM retirement and cold re-acquire.
        let _ = self.file.unlock();
        if self.shared {
            release_in_process_shared_lock(&self.lock_path);
        } else {
            in_process_disk_locks()
                .lock()
                .expect("home disk lock table poisoned")
                .remove(&self.lock_path);
        }
    }
}

pub(crate) fn is_lock_path_held_in_process(lock_path: &Path) -> bool {
    in_process_disk_locks()
        .lock()
        .expect("home disk lock table poisoned")
        .contains_key(lock_path)
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn is_lock_path_held_exclusively_in_process(lock_path: &Path) -> bool {
    matches!(
        in_process_disk_locks()
            .lock()
            .expect("home disk lock table poisoned")
            .get(lock_path),
        Some(InProcessLockMode::Exclusive)
    )
}

pub(crate) fn session_lock_path_for_home_disk(home_disk_path: &Path) -> PathBuf {
    let mut name = home_disk_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "home.img".into());
    name.push(".session.lock");
    home_disk_path.with_file_name(name)
}

/// Computes the disposable writable ext4 rootfs clone path sibling to `home_disk_path`.
pub fn disposable_root_ext4_path_for_home(home_disk_path: &Path) -> PathBuf {
    let home_name = home_disk_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("home.img");
    home_disk_path.with_file_name(format!("{home_name}.root-rw.ext4"))
}

#[cfg(unix)]
fn same_sidecar_parent_dir(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => {
            ma.is_dir() && mb.is_dir() && ma.dev() == mb.dev() && ma.ino() == mb.ino()
        }
        (Err(_), Err(_)) => a == b,
        _ => false,
    }
}

#[cfg(windows)]
fn normalize_windows_path_for_cmp(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string()
}

/// Returns `path` with its parent directory canonicalized (when existing) while
/// preserving the exact leaf filename so lock/marker sidecars always anchor to
/// one canonical sidecar directory without following a symlinked disk file itself.
pub fn canonical_sidecar_disk_path(path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

/// Validates that two home-disk paths refer to the exact same sidecar directory
/// and filename (so `.lock`, `.session.lock`, and `.unpreserved-projection.json`
/// siblings are guaranteed identical).
///
/// Rejects symlinks on the disk path itself (preventing a symlinked `home.vhdx`
/// in another store from passing identity checks while using a different sidecar
/// directory!), establishes true sidecar parent directory identity (kernel
/// `(dev, ino)` on Unix; exact canonicalized `GetFinalPathNameByHandleW` path
/// equality on Windows — matching case-insensitive NTFS aliases while rejecting
/// per-directory case-sensitive `Store` vs `store` directories without blind
/// case-folding), and requires exact leaf filenames.
pub fn home_disk_sidecar_paths_match(a: &Path, b: &Path) -> bool {
    if std::fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink())
        || std::fs::symlink_metadata(b).is_ok_and(|m| m.file_type().is_symlink())
    {
        return false;
    }
    let (Some(parent_a), Some(name_a)) = (a.parent(), a.file_name()) else {
        return false;
    };
    let (Some(parent_b), Some(name_b)) = (b.parent(), b.file_name()) else {
        return false;
    };
    if parent_a.as_os_str().is_empty() || parent_b.as_os_str().is_empty() {
        return false;
    }
    if name_a != name_b {
        return false;
    }

    #[cfg(unix)]
    {
        same_sidecar_parent_dir(parent_a, parent_b)
    }
    #[cfg(windows)]
    {
        match (
            std::fs::canonicalize(parent_a),
            std::fs::canonicalize(parent_b),
        ) {
            (Ok(ca), Ok(cb)) => ca == cb,
            (Err(_), Err(_)) => {
                normalize_windows_path_for_cmp(parent_a) == normalize_windows_path_for_cmp(parent_b)
            }
            _ => false,
        }
    }
}

/// Computes the host-side durable marker path recording unresolved volatile
/// projection data for an account VM so cross-launch recycling / non-forced
/// stop fail closed even after CLI process exit.
pub fn unpreserved_projection_marker_path(home_disk_path: &Path) -> PathBuf {
    let home_name = home_disk_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("home.img");
    home_disk_path.with_file_name(format!("{home_name}.unpreserved-projection.json"))
}

/// Parsed host-side unresolved-projection marker metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpreservedProjectionMarker {
    pub vm_id: Option<String>,
    pub runtime_id: Option<String>,
    pub reason: String,
    pub recorded_at_unix: Option<i64>,
    pub unreadable: bool,
    pub marker_path: PathBuf,
}

impl UnpreservedProjectionMarker {
    /// Formats the marker reason with its filesystem location appended at most once.
    pub fn display_reason(&self) -> String {
        if self.unreadable {
            return self.reason.clone();
        }
        format!(
            "{} (marker: {})",
            strip_trailing_marker_suffix(&self.reason),
            self.marker_path.display()
        )
    }
}

/// Strips any accidentally persisted trailing ` (marker: ...)` suffix(es) from
/// legacy marker files so diagnostic messages never duplicate the marker path.
fn strip_trailing_marker_suffix(mut raw: &str) -> &str {
    loop {
        let trimmed = raw.trim_end();
        let Some(idx) = trimmed.rfind(" (marker: ") else {
            return trimmed;
        };
        if !trimmed.ends_with(')') {
            return trimmed;
        }
        raw = &trimmed[..idx];
    }
}

/// Returns true ONLY when persisting a refusal/unresolved marker for
/// `runtime_id` is safe without overwriting or rebinding a historical,
/// legacy (`runtime_id: None`), unreadable, or different-runtime incident.
pub fn should_persist_unpreserved_marker_for_runtime(
    existing: Option<&UnpreservedProjectionMarker>,
    runtime_id: Option<&str>,
) -> bool {
    match existing {
        None => true,
        Some(m) if m.unreadable => false,
        Some(m) => {
            let norm_rt = runtime_id.map(str::trim).filter(|s| !s.is_empty());
            m.runtime_id.as_deref().is_some() && m.runtime_id.as_deref() == norm_rt
        }
    }
}

/// Atomically persists a host-side `0600` marker recording unpreserved volatile
/// projection data for `vm_id`, optionally tagged with the live VM's `runtime_id`.
/// Returns `Err` if creation, writing, syncing, or atomic rename fails so callers
/// never fail open silently.
pub fn write_unpreserved_projection_marker_with_runtime(
    home_disk_path: &Path,
    vm_id: &str,
    runtime_id: Option<&str>,
    reason: &str,
) -> Result<(), VmError> {
    use std::io::Write;

    let marker_path = unpreserved_projection_marker_path(home_disk_path);
    if let Some(parent) = marker_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let clean_reason = strip_trailing_marker_suffix(reason);
    let normalized_runtime = runtime_id.map(str::trim).filter(|s| !s.is_empty());
    let mut payload = serde_json::json!({
        "vm_id": vm_id,
        "reason": clean_reason,
        "recorded_at_unix": chrono::Utc::now().timestamp(),
    });
    if let (Some(rt), Some(obj)) = (normalized_runtime, payload.as_object_mut()) {
        obj.insert(
            "runtime_id".to_string(),
            serde_json::Value::String(rt.to_string()),
        );
    }
    let mut bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| VmError::SessionSync(format!("serialize projection marker: {e}")))?;
    bytes.push(b'\n');
    let tmp = marker_path.with_file_name(format!(
        ".unpreserved-proj.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res: std::io::Result<()> = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &marker_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        tracing::error!(
            vm_id,
            marker = %marker_path.display(),
            error = %err,
            "failed persisting durable unpreserved-projection marker"
        );
        return Err(VmError::SessionSync(format!(
            "failed persisting durable unpreserved-projection marker '{}': {err}",
            marker_path.display()
        )));
    }
    Ok(())
}

/// Atomically persists a host-side `0600` marker recording unpreserved volatile
/// projection data for `vm_id`. Returns `Err` if creation, writing, syncing, or
/// atomic rename fails so callers never fail open silently.
pub fn write_unpreserved_projection_marker(
    home_disk_path: &Path,
    vm_id: &str,
    reason: &str,
) -> Result<(), VmError> {
    write_unpreserved_projection_marker_with_runtime(home_disk_path, vm_id, None, reason)
}

/// Reads structured host-side unresolved-projection marker metadata for `home_disk_path`.
///
/// Strictly distinguishes `NotFound` (`None`) from ALL other I/O/permission/parse
/// errors (returning `Some(UnpreservedProjectionMarker { unreadable: true, .. })`
/// so protection ALWAYS fails closed!).
pub fn read_unpreserved_projection_marker_info(
    home_disk_path: &Path,
) -> Option<UnpreservedProjectionMarker> {
    let marker_path = unpreserved_projection_marker_path(home_disk_path);
    let raw = match std::fs::read_to_string(&marker_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            return Some(UnpreservedProjectionMarker {
                vm_id: None,
                runtime_id: None,
                reason: format!(
                    "unreadable projection marker at {} ({e}); failing closed to protect volatile data",
                    marker_path.display()
                ),
                recorded_at_unix: None,
                unreadable: true,
                marker_path,
            });
        }
    };
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(reason) = val.get("reason").and_then(|v| v.as_str())
    {
        let vm_id = val
            .get("vm_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let runtime_id = val
            .get("runtime_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let recorded_at_unix = val.get("recorded_at_unix").and_then(|v| v.as_i64());
        return Some(UnpreservedProjectionMarker {
            vm_id,
            runtime_id,
            reason: strip_trailing_marker_suffix(reason).to_string(),
            recorded_at_unix,
            unreadable: false,
            marker_path,
        });
    }
    Some(UnpreservedProjectionMarker {
        vm_id: None,
        runtime_id: None,
        reason: format!(
            "unpreserved volatile projection marker present at {}",
            marker_path.display()
        ),
        recorded_at_unix: None,
        unreadable: true,
        marker_path,
    })
}

/// Reads any host-side unresolved-projection marker for `home_disk_path`.
///
/// Strictly distinguishes `NotFound` (`None`) from ALL other I/O/permission
/// errors (returning `Some("unreadable projection marker ...")` so protection
/// ALWAYS fails closed!).
pub fn read_unpreserved_projection_marker(home_disk_path: &Path) -> Option<String> {
    read_unpreserved_projection_marker_info(home_disk_path).map(|m| m.display_reason())
}

/// Removes the host-side unresolved-projection marker (called only on explicit
/// forced teardown `berth vm stop --force`).
pub fn clear_unpreserved_projection_marker(home_disk_path: &Path) {
    let _ = std::fs::remove_file(unpreserved_projection_marker_path(home_disk_path));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InProcessLockMode {
    Exclusive,
    Shared(usize),
}

fn in_process_disk_locks() -> &'static StdMutex<HashMap<PathBuf, InProcessLockMode>> {
    static LOCKS: OnceLock<StdMutex<HashMap<PathBuf, InProcessLockMode>>> = OnceLock::new();
    LOCKS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn release_in_process_shared_lock(lock_path: &Path) {
    let mut active = in_process_disk_locks()
        .lock()
        .expect("home disk lock table poisoned");
    let remove_entry = match active.get_mut(lock_path) {
        Some(InProcessLockMode::Shared(count)) if *count > 1 => {
            *count -= 1;
            false
        }
        Some(InProcessLockMode::Shared(_)) => true,
        _ => false,
    };
    if remove_entry {
        active.remove(lock_path);
    }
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

/// Exclusive ownership bundle holding `HomeDiskLock` (plus optional paired
/// `.session.lock` guard on direct Unix backends so direct & daemon modes share
/// identical `.session.lock` -> `.lock` admission serialization!), optional
/// `ImagePin`, and optional disposable per-VM writable rootfs clone until VM
/// termination is confirmed.
struct VmResourceLease {
    home_lock: Option<HomeDiskLock>,
    direct_session_lock: Option<HomeDiskLock>,
    image_pin: Option<ImagePin>,
    disposable_root_path: Option<PathBuf>,
}

impl VmResourceLease {
    fn new(
        home_lock: HomeDiskLock,
        direct_session_lock: Option<HomeDiskLock>,
        image_pin: Option<ImagePin>,
        disposable_root_path: Option<PathBuf>,
    ) -> Self {
        Self {
            home_lock: Some(home_lock),
            direct_session_lock,
            image_pin,
            disposable_root_path,
        }
    }

    fn session_owner_token(&self) -> Option<&str> {
        self.home_lock.as_ref().and_then(HomeDiskLock::owner_token)
    }

    fn home_disk_path(&self) -> Option<&Path> {
        self.home_lock.as_ref().map(HomeDiskLock::home_disk_path)
    }

    fn has_confirmed_exclusive_home_lock(&self) -> bool {
        self.home_lock
            .as_ref()
            .is_some_and(HomeDiskLock::has_exclusive_lock)
    }

    fn try_upgrade_shared_home_lock(&mut self) -> Result<(), VmError> {
        let Some(ref lock) = self.home_lock else {
            return Err(VmError::LockConflict(
                "cannot confirm exclusive session lock ownership: home disk lock is absent".into(),
            ));
        };
        if lock.released {
            return Err(VmError::LockConflict(format!(
                "cannot confirm exclusive session lock ownership: lock '{}' was released",
                lock.lock_path.display()
            )));
        }
        if !lock.is_shared() {
            return Ok(());
        }
        let home_disk_path = lock.home_disk_path().to_path_buf();
        drop(self.home_lock.take());
        match HomeDiskLock::acquire_session(&home_disk_path) {
            Ok(excl) => {
                self.home_lock = Some(excl);
                Ok(())
            }
            Err(err) => {
                self.home_lock = HomeDiskLock::acquire_session_shared(&home_disk_path).ok();
                Err(err)
            }
        }
    }

    fn downgrade_home_lock_to_shared(&mut self) -> Result<(), VmError> {
        match self.home_lock.as_mut() {
            Some(lock) => lock.downgrade_to_shared(),
            None => Err(VmError::LockConflict(
                "cannot downgrade absent session lock to shared mode".into(),
            )),
        }
    }

    fn detach_preserving_vm_resources(mut self) {
        // Keep `disposable_root_path` (`root-rw.*`) and `image_pin` (`refs/<vm_id>.ref`)
        // intact because the warm VM remains running in the persistent host daemon;
        // release ONLY `home_lock` so the next sequential CLI session can attach immediately.
        self.disposable_root_path.take();
        if let Some(mut pin) = self.image_pin.take() {
            pin.released = true;
        }
        let _ = self.home_lock.take();
        let _ = self.direct_session_lock.take();
    }

    fn release_confirmed(mut self) {
        if let Some(root_clone) = self.disposable_root_path.take() {
            let _ = std::fs::remove_file(&root_clone);
        }
        if let Some(pin) = self.image_pin.take() {
            pin.release_confirmed();
        }
        let _ = self.home_lock.take();
        let _ = self.direct_session_lock.take();
    }
}

/// Prepares a disposable per-VM writable clone of a verified golden `ext4` rootfs
/// image next to `home_disk_path` (same filesystem volume so APFS `cp -c` / Linux
/// `cp --reflink=auto` performs an instant zero-byte COW clone).
pub(crate) fn prepare_disposable_ext4_root_clone(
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
    /// True ONLY when this VM was freshly cold-booted by this manager and
    /// failed before ever being published to `self.vms` or shared with any sibling.
    unpublished_cold_rollback: bool,
}

type InFlightHandlesMap = HashMap<
    String,
    (
        VmHandle,
        Option<GuestTransport>,
        Option<PathBuf>,
        Arc<tokio::sync::RwLock<bool>>,
    ),
>;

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
            .any(|(_, tr, home_disk, _)| {
                tr.as_ref().is_some_and(|t| {
                    t.projection_unresolved() || t.unpreserved_data_refusal().is_some()
                }) || (home_disk
                    .as_deref()
                    .and_then(read_unpreserved_projection_marker)
                    .is_some()
                    && !tr.as_ref().is_some_and(|t| t.shutdown_confirmed_ready()))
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

            // Cold path: capture ONE coherent capability snapshot BEFORE touching
            // locks, pins, or disk so transient capability probe failures can never
            // mix incompatible lock/preflight/root-clone strategies (Round 15 P1-1)!
            let strategy_backend = Arc::clone(&backend);
            let strategy = match tokio::task::spawn_blocking(move || {
                strategy_backend.acquisition_strategy_snapshot()
            })
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    let _ = reply_tx.send(Err(err));
                    return;
                }
                Err(join_err) => {
                    let _ = reply_tx.send(Err(VmError::Backend {
                        backend: backend.name(),
                        message: format!("acquisition strategy probe task failed: {join_err}"),
                    }));
                    return;
                }
            };
            let multi_session_vmhost = strategy.multi_session_vmhost;
            let use_session_lock = strategy.owns_vm_lifetime_disk_lock;
            let persistent_warm = strategy.persistent_warm;
            let direct_pair_session_lock =
                cfg!(unix) && !use_session_lock && backend.name() != "hcs" && !persistent_warm;
            let lock_deadline = Instant::now() + config.home_lock_wait_timeout;
            let (mut home_lock, direct_session_lock) = loop {
                if reply_tx.is_closed() {
                    return;
                }
                let acq = if multi_session_vmhost {
                    HomeDiskLock::acquire_session_shared(&spec_owned.layers.home_disk_path)
                        .map(|l| (l, None))
                } else if use_session_lock {
                    HomeDiskLock::acquire_session(&spec_owned.layers.home_disk_path)
                        .map(|l| (l, None))
                } else if direct_pair_session_lock {
                    HomeDiskLock::acquire_session(&spec_owned.layers.home_disk_path).and_then(
                        |sess_lock| {
                            HomeDiskLock::acquire(&spec_owned.layers.home_disk_path)
                                .map(|disk_lock| (disk_lock, Some(sess_lock)))
                        },
                    )
                } else {
                    HomeDiskLock::acquire(&spec_owned.layers.home_disk_path).map(|l| (l, None))
                };
                match acq {
                    Ok((lock, sess_opt)) => {
                        if reply_tx.is_closed() {
                            drop(lock);
                            drop(sess_opt);
                            return;
                        }
                        break (lock, sess_opt);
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
            let mut session_owner_token = home_lock.owner_token().map(str::to_string);
            // Persistent warm-VM preflight: inspect any already-running warm VM
            // in the host daemon, allow sibling sessions with matching spec when
            // `multi_session` is supported, wait/fail-closed on drift or
            // single-session contention, cleanly recycle idle VMs whose
            // generation/region/spec drifted, and release stale refs ONLY when
            // absence is affirmatively confirmed.
            let mut warm_reattach_candidate = false;
            // Held across stale-pin release + `ImagePin::acquire` (and direct
            // writable-root clone when `!manages_writable_root_clone()`) when
            // the daemon owns `<home>.lock` so a direct-first launch can NEVER
            // race pin updates or writable-root preparation.
            let mut lifetime_pin_guard: Option<HomeDiskLock> = None;
            if persistent_warm {
                'preflight: loop {
                    let mut inspection_confirmed_absent = false;
                    let warm_info = loop {
                        if reply_tx.is_closed() {
                            drop(home_lock);
                            return;
                        }
                        let inspect_backend = Arc::clone(&backend);
                        let inspect_vm_id = spec_owned.vm_id.clone();
                        let inspect_token = session_owner_token.clone();
                        let inspect_res = tokio::task::spawn_blocking(move || {
                            inspect_backend
                                .inspect_warm_vm_for_owner(&inspect_vm_id, inspect_token.as_deref())
                        })
                        .await;
                        match inspect_res {
                            Ok(Ok(Some(warm))) if warm.active_connections > 0 => {
                                if multi_session_vmhost
                                    && warm.state.eq_ignore_ascii_case("Running")
                                {
                                    let match_backend = Arc::clone(&backend);
                                    let match_warm = warm.clone();
                                    let match_spec = spec_owned.clone();
                                    let match_res = tokio::task::spawn_blocking(move || {
                                        match_backend.warm_vm_matches_spec(&match_warm, &match_spec)
                                    })
                                    .await;
                                    match match_res {
                                        Ok(Ok(true)) => break Some(warm),
                                        Ok(Ok(false)) => {
                                            if !config.home_lock_wait_timeout.is_zero()
                                                && Instant::now() < lock_deadline
                                            {
                                                let rem = lock_deadline
                                                    .saturating_duration_since(Instant::now());
                                                tokio::select! {
                                                    biased;
                                                    _ = reply_tx.closed() => {
                                                        drop(home_lock);
                                                        return;
                                                    }
                                                    _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
                                                }
                                                continue;
                                            }
                                            drop(home_lock);
                                            let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                                "warm VM '{}' has {} active sibling session(s) connected with a different generation/region; close active sessions or select another account with `--account`",
                                                spec_owned.vm_id, warm.active_connections
                                            ))));
                                            return;
                                        }
                                        Ok(Err(err)) => {
                                            drop(home_lock);
                                            let _ = reply_tx.send(Err(err));
                                            return;
                                        }
                                        Err(join_err) => {
                                            drop(home_lock);
                                            let _ = reply_tx.send(Err(VmError::Backend {
                                                backend: backend.name(),
                                                message: format!(
                                                    "warm_vm_matches_spec task failed: {join_err}"
                                                ),
                                            }));
                                            return;
                                        }
                                    }
                                }
                                if !config.home_lock_wait_timeout.is_zero()
                                    && Instant::now() < lock_deadline
                                {
                                    let rem =
                                        lock_deadline.saturating_duration_since(Instant::now());
                                    tokio::select! {
                                        biased;
                                        _ = reply_tx.closed() => {
                                            drop(home_lock);
                                            return;
                                        }
                                        _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
                                    }
                                    continue;
                                }
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                    "warm VM '{}' has {} active session(s) connected; wait for it to finish or select another account with `--account`",
                                    spec_owned.vm_id, warm.active_connections
                                ))));
                                return;
                            }
                            Ok(Ok(Some(warm))) if warm.state.eq_ignore_ascii_case("Prewarming") => {
                                // An in-flight startup pre-warm holds `<home>.lock` inside the
                                // daemon; wait cleanly until it finishes or fails rather than
                                // mistaking it for a competing direct VM.
                                if !config.home_lock_wait_timeout.is_zero()
                                    && Instant::now() < lock_deadline
                                {
                                    let rem =
                                        lock_deadline.saturating_duration_since(Instant::now());
                                    tokio::select! {
                                        biased;
                                        _ = reply_tx.closed() => {
                                            drop(home_lock);
                                            return;
                                        }
                                        _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
                                    }
                                    continue;
                                }
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                    "warm VM '{}' is currently pre-warming on the host daemon; retry shortly",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            Ok(Ok(Some(warm))) => break Some(warm),
                            Ok(Ok(None)) => {
                                inspection_confirmed_absent = true;
                                break None;
                            }
                            Ok(Err(err)) => {
                                // Fail closed on inconclusive warm-VM inspection so we NEVER
                                // fall through to EnsureVm or bypass projection markers.
                                drop(home_lock);
                                let _ = reply_tx.send(Err(err));
                                return;
                            }
                            Err(join_err) => {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::Backend {
                                    backend: backend.name(),
                                    message: format!("warm VM inspection task failed: {join_err}"),
                                }));
                                return;
                            }
                        }
                    };

                    if let Some(warm) = warm_info {
                        let match_backend = Arc::clone(&backend);
                        let match_warm = warm.clone();
                        let match_spec = spec_owned.clone();
                        let matches = match tokio::task::spawn_blocking(move || {
                            match_backend.warm_vm_matches_spec(&match_warm, &match_spec)
                        })
                        .await
                        {
                            Ok(Ok(m)) => m,
                            Ok(Err(err)) => {
                                // Never misclassify a spec-comparison error as drift and
                                // trigger destructive recycling; fail closed preserving VM.
                                drop(home_lock);
                                let _ = reply_tx.send(Err(err));
                                return;
                            }
                            Err(join_err) => {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::Backend {
                                    backend: backend.name(),
                                    message: format!(
                                        "warm_vm_matches_spec task failed: {join_err}"
                                    ),
                                }));
                                return;
                            }
                        };

                        if matches {
                            warm_reattach_candidate = true;
                            break 'preflight;
                        }

                        // Any mutating transition (idle drift recycle or persisted-record
                        // cancellation) requires EXCLUSIVE `.session.lock` ownership BEFORE
                        // modifying pins, recycling, or cold-booting (P1-1).
                        if home_lock.is_shared() {
                            drop(home_lock);
                            match HomeDiskLock::acquire_session(&spec_owned.layers.home_disk_path) {
                                Ok(excl) => {
                                    session_owner_token = excl.owner_token().map(str::to_string);
                                    home_lock = excl;
                                    // Re-inspect under exclusive ownership in case a sibling
                                    // transitioned or booted the VM while we upgraded.
                                    continue 'preflight;
                                }
                                Err(VmError::LockConflict(_))
                                    if !config.home_lock_wait_timeout.is_zero()
                                        && Instant::now() < lock_deadline =>
                                {
                                    let rem =
                                        lock_deadline.saturating_duration_since(Instant::now());
                                    tokio::select! {
                                        biased;
                                        _ = reply_tx.closed() => return,
                                        _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
                                    }
                                    // Re-acquire shared lock and re-inspect (sibling may have
                                    // finished booting/recycling and downgraded to shared!).
                                    home_lock = loop {
                                        if reply_tx.is_closed() {
                                            return;
                                        }
                                        match HomeDiskLock::acquire_session_shared(
                                            &spec_owned.layers.home_disk_path,
                                        ) {
                                            Ok(sh) => break sh,
                                            Err(VmError::LockConflict(_))
                                                if Instant::now() < lock_deadline =>
                                            {
                                                let rem2 = lock_deadline
                                                    .saturating_duration_since(Instant::now());
                                                tokio::select! {
                                                    biased;
                                                    _ = reply_tx.closed() => return,
                                                    _ = tokio::time::sleep(rem2.min(Duration::from_millis(100))) => {}
                                                }
                                            }
                                            Err(err) => {
                                                let _ = reply_tx.send(Err(err));
                                                return;
                                            }
                                        }
                                    };
                                    session_owner_token = None;
                                    continue 'preflight;
                                }
                                Err(VmError::LockConflict(_)) => {
                                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                        "warm VM '{}' became busy with another active session before idle drift recycle; close active sessions or select another account with `--account`",
                                        spec_owned.vm_id
                                    ))));
                                    return;
                                }
                                Err(err) => {
                                    let _ = reply_tx.send(Err(err));
                                    return;
                                }
                            }
                        }

                        if warm.state.eq_ignore_ascii_case("Running") {
                            // Verify authoritative daemon disk, activity, & marker state
                            // BEFORE attempting automatic drift recycling so a mismatched
                            // `--store-dir`, unknown activity, or backend-reported unresolved
                            // marker can NEVER trigger shutdown against another store's live VM!
                            if !warm.activity_known {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                    "refusing to recycle warm VM '{}': host daemon did not confirm session activity",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            if warm.has_unpreserved_projection {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                    "refusing to recycle warm VM '{}': backend reports an unresolved projection marker on the live VM",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            match warm.home_disk_path.as_deref() {
                                Some(daemon_home)
                                    if !home_disk_sidecar_paths_match(
                                        &spec_owned.layers.home_disk_path,
                                        daemon_home,
                                    ) =>
                                {
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                        "refusing to recycle warm VM '{}': requested home disk '{}' does not match daemon's authoritative home disk '{}'",
                                        spec_owned.vm_id,
                                        spec_owned.layers.home_disk_path.display(),
                                        daemon_home.display()
                                    ))));
                                    return;
                                }
                                None if backend.name() == "hcs" => {
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                        "refusing to recycle HCS warm VM '{}': daemon did not report an authoritative home_disk_path",
                                        spec_owned.vm_id
                                    ))));
                                    return;
                                }
                                _ => {}
                            }
                            let recycle_home_disk = warm
                                .home_disk_path
                                .as_deref()
                                .map(canonical_sidecar_disk_path)
                                .unwrap_or_else(|| {
                                    canonical_sidecar_disk_path(&spec_owned.layers.home_disk_path)
                                });
                            if let Some(marker_reason) =
                                read_unpreserved_projection_marker(&recycle_home_disk)
                            {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                    "refusing to recycle warm VM '{}' due to unresolved projection marker: {marker_reason}",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            tracing::info!(
                                vm_id = %spec_owned.vm_id,
                                old_gen = ?warm.generation_id,
                                new_gen = %spec_owned.generation_id,
                                "idle warm VM drifted (generation/region/spec); recycling cleanly"
                            );
                            let old_handle = VmHandle {
                                vm_id: warm.vm_id.clone(),
                                account_key: spec_owned.account_key.clone(),
                                backend_name: backend.name().to_string(),
                                generation_id: warm
                                    .generation_id
                                    .clone()
                                    .unwrap_or_else(|| spec_owned.generation_id.clone()),
                                runtime_id: warm.runtime_id.clone(),
                                control_endpoint: warm.control_endpoint.clone().unwrap_or_default(),
                                vsock_cid: spec_owned.vsock_cid,
                                vsock_port: spec_owned.vsock_port,
                                pid: None,
                                created_at_unix: warm.last_used_unix,
                            };
                            // R7 P1-02: Preflight host-side shutdown capability (e.g. HCS
                            // `runtime_bound_shutdown`) BEFORE opening transport or sending
                            // irreversible guest `Shutdown`, so a legacy `87434fb` VM host
                            // never leaves a half-stopped guest!
                            let pb = Arc::clone(&backend);
                            let ph = old_handle.clone();
                            let preflight_res = tokio::task::spawn_blocking(move || {
                                pb.preflight_shutdown_capability(&ph, false)
                            })
                            .await
                            .map_err(|e| VmError::Backend {
                                backend: backend.name(),
                                message: format!("recycle shutdown preflight task failed: {e}"),
                            })
                            .and_then(|r| r);
                            if let Err(err) = preflight_res {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(err));
                                return;
                            }
                            // Send graceful guest Shutdown (with fstrim) and wait strictly
                            // beyond guestd's 13s refusal window before recycling!
                            let mut guest_shutdown_confirmed = false;
                            if backend.name() == "hcs"
                                || (!old_handle.control_endpoint.is_empty()
                                    && backend.name() != "fake")
                            {
                                let ob = Arc::clone(&backend);
                                let oh = old_handle.clone();
                                let rt_h = tokio::runtime::Handle::current();
                                let open_res = tokio::task::spawn_blocking(move || {
                                    let _enter = rt_h.enter();
                                    ob.open_transport(&oh)
                                })
                                .await;
                                let old_tr = match open_res {
                                    Ok(Ok(tr)) => tr,
                                    Ok(Err(err)) => {
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(err));
                                        return;
                                    }
                                    Err(join_err) => {
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(VmError::Backend {
                                            backend: backend.name(),
                                            message: format!(
                                                "recycle open_transport task failed: {join_err}"
                                            ),
                                        }));
                                        return;
                                    }
                                };
                                // R9 P1-05: Verify `runtime_bound_shutdown` directly from
                                // this opened transport's `StreamReady` frame BEFORE sending
                                // irreversible guest `Shutdown`, closing the race where a
                                // legacy daemon took over after a modern `Pong` probe!
                                if !old_handle.runtime_id.trim().is_empty()
                                    && !old_tr.supports_runtime_bound_shutdown()
                                {
                                    old_tr.close().await;
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::Backend {
                                        backend: backend.name(),
                                        message: format!(
                                            "refusing to recycle warm VM '{}': connected vmhost relay did not advertise `runtime_bound_shutdown` in StreamReady; upgrade berth-vmhost first",
                                            spec_owned.vm_id
                                        ),
                                    }));
                                    return;
                                }
                                let send_res = tokio::time::timeout(
                                    Duration::from_secs(3),
                                    old_tr.send_control(ControlMessage::Shutdown {
                                        grace_ms: 2_000,
                                        fstrim: true,
                                    }),
                                )
                                .await;
                                if !matches!(send_res, Ok(Ok(_))) {
                                    old_tr.close().await;
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                        "refusing to recycle warm VM '{}': failed delivering graceful Shutdown to guest",
                                        spec_owned.vm_id
                                    ))));
                                    return;
                                }
                                // Require EXPLICIT affirmative `__shutdown_ready__` confirmation
                                // while distinguishing `E_VM_BUSY` from unpreserved volatile data!
                                let outcome = old_tr
                                    .wait_for_shutdown_confirmed_or_refused_outcome(
                                        Duration::from_secs(16),
                                    )
                                    .await;
                                if outcome.is_ok() {
                                    let _ = old_tr.wait_for_closed(Duration::from_secs(3)).await;
                                }
                                old_tr.close().await;
                                match outcome {
                                    Ok(()) => {
                                        guest_shutdown_confirmed = true;
                                    }
                                    Err(ShutdownWaitError::VmBusy(reason)) => {
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                            "refusing to recycle warm VM '{}': shared VM is busy ({reason})",
                                            spec_owned.vm_id
                                        ))));
                                        return;
                                    }
                                    Err(ShutdownWaitError::UnpreservedData(refusal)) => {
                                        let mut marker_note = String::new();
                                        let old_rt_opt = (!old_handle.runtime_id.trim().is_empty())
                                            .then_some(old_handle.runtime_id.as_str());
                                        let existing = read_unpreserved_projection_marker_info(
                                            &recycle_home_disk,
                                        );
                                        if should_persist_unpreserved_marker_for_runtime(
                                            existing.as_ref(),
                                            old_rt_opt,
                                        ) && let Err(m_err) =
                                            write_unpreserved_projection_marker_with_runtime(
                                                &recycle_home_disk,
                                                &spec_owned.vm_id,
                                                old_rt_opt,
                                                &refusal,
                                            )
                                        {
                                            marker_note = format!("; warning: {m_err}");
                                        }
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                            "refusing to recycle warm VM '{}': guest refused Shutdown to protect volatile data ({refusal}{marker_note}); use `berth vm stop --force` if safe",
                                            spec_owned.vm_id
                                        ))));
                                        return;
                                    }
                                    Err(ShutdownWaitError::Unconfirmed(reason)) => {
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                            "refusing to recycle warm VM '{}': guest did not confirm safe Shutdown ({reason}); use `berth vm stop --force` if safe",
                                            spec_owned.vm_id
                                        ))));
                                        return;
                                    }
                                }
                            }
                            let rb = Arc::clone(&backend);
                            let rh = old_handle.clone();
                            let rt_tok = session_owner_token.clone();
                            let grace = config.shutdown_grace.min(Duration::from_secs(5));
                            let recycle_res = tokio::task::spawn_blocking(move || {
                                rb.shutdown_graceful_outcome_for_owner(
                                    &rh,
                                    true,
                                    grace,
                                    rt_tok.as_deref(),
                                )
                            })
                            .await
                            .map_err(|e| VmError::Backend {
                                backend: backend.name(),
                                message: format!("warm VM recycle shutdown task failed: {e}"),
                            })
                            .and_then(|r| r);
                            let shutdown_outcome = match recycle_res {
                                Ok(outcome) => outcome,
                                Err(err) => {
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(err));
                                    return;
                                }
                            };
                            // Apply the exact same runtime-bound, post-graceful-termination
                            // clearance invariant as normal shutdown: NEVER clear markers
                            // before host shutdown succeeds or after forced termination!
                            let old_rt_opt = (!old_handle.runtime_id.trim().is_empty())
                                .then_some(old_handle.runtime_id.as_str());
                            if guest_shutdown_confirmed
                                && shutdown_outcome == ShutdownOutcome::Graceful
                                && let Some(ref marker) =
                                    read_unpreserved_projection_marker_info(&recycle_home_disk)
                                && !marker.unreadable
                                && marker.runtime_id.as_deref().is_some()
                                && marker.runtime_id.as_deref() == old_rt_opt
                            {
                                clear_unpreserved_projection_marker(&recycle_home_disk);
                            }
                            if use_session_lock
                                && spec_owned
                                    .layers
                                    .home_disk_path
                                    .parent()
                                    .is_some_and(Path::is_dir)
                            {
                                match HomeDiskLock::acquire(&spec_owned.layers.home_disk_path) {
                                    Ok(guard) => lifetime_pin_guard = Some(guard),
                                    Err(err) => {
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(err));
                                        return;
                                    }
                                }
                            }
                            if let Some(ref store) = image_store {
                                let _ = store.release_ref(&spec_owned.vm_id);
                            }
                            break 'preflight;
                        } else if warm.state.eq_ignore_ascii_case("Persisted") {
                            if !warm.activity_known {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                    "refusing to cancel persisted warm VM '{}': host daemon did not confirm session activity",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            if warm.has_unpreserved_projection {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                    "refusing to cancel persisted warm VM '{}': backend reports an unresolved projection marker",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            match warm.home_disk_path.as_deref() {
                                Some(daemon_home)
                                    if !home_disk_sidecar_paths_match(
                                        &spec_owned.layers.home_disk_path,
                                        daemon_home,
                                    ) =>
                                {
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                        "refusing to cancel persisted warm VM '{}': requested home disk '{}' does not match daemon's authoritative home disk '{}'",
                                        spec_owned.vm_id,
                                        spec_owned.layers.home_disk_path.display(),
                                        daemon_home.display()
                                    ))));
                                    return;
                                }
                                None if backend.name() == "hcs" => {
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                        "refusing to cancel persisted HCS warm VM '{}': daemon did not report an authoritative home_disk_path",
                                        spec_owned.vm_id
                                    ))));
                                    return;
                                }
                                _ => {}
                            }
                            let persisted_home_disk = warm
                                .home_disk_path
                                .as_deref()
                                .map(canonical_sidecar_disk_path)
                                .unwrap_or_else(|| {
                                    canonical_sidecar_disk_path(&spec_owned.layers.home_disk_path)
                                });
                            if let Some(marker_reason) =
                                read_unpreserved_projection_marker(&persisted_home_disk)
                            {
                                drop(home_lock);
                                let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                                    "refusing to cancel persisted warm VM '{}' due to unresolved projection marker: {marker_reason}",
                                    spec_owned.vm_id
                                ))));
                                return;
                            }
                            // Persisted non-running record whose generation or spec drifted:
                            // hold the actual VM-lifetime `<home>.lock` atomically across
                            // stale-entry cancellation + pin replacement so a direct-first
                            // VM can NEVER lose its pin or race acquisition!
                            if use_session_lock
                                && persisted_home_disk.parent().is_some_and(Path::is_dir)
                            {
                                match HomeDiskLock::acquire(&persisted_home_disk) {
                                    Ok(guard) => lifetime_pin_guard = Some(guard),
                                    Err(err) => {
                                        drop(home_lock);
                                        let _ = reply_tx.send(Err(err));
                                        return;
                                    }
                                }
                            }
                            let stale_handle = VmHandle {
                                vm_id: warm.vm_id.clone(),
                                account_key: spec_owned.account_key.clone(),
                                backend_name: backend.name().to_string(),
                                generation_id: warm
                                    .generation_id
                                    .clone()
                                    .unwrap_or_else(|| spec_owned.generation_id.clone()),
                                runtime_id: warm.runtime_id.clone(),
                                control_endpoint: String::new(),
                                vsock_cid: spec_owned.vsock_cid,
                                vsock_port: spec_owned.vsock_port,
                                pid: None,
                                created_at_unix: warm.last_used_unix,
                            };
                            let rb = Arc::clone(&backend);
                            let clear_res = tokio::task::spawn_blocking(move || {
                                rb.cancel_persisted_warm_vm(&stale_handle)
                            })
                            .await;
                            // Require confirmed successful cancellation before touching pins!
                            match clear_res {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    drop(lifetime_pin_guard);
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(err));
                                    return;
                                }
                                Err(join_err) => {
                                    drop(lifetime_pin_guard);
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(VmError::Backend {
                                        backend: backend.name(),
                                        message: format!(
                                            "persisted warm VM cancellation task failed: {join_err}"
                                        ),
                                    }));
                                    return;
                                }
                            }
                            if let Some(ref store) = image_store
                                && let Ok(refs) = store.list_refs()
                                && let Some(pinned_gen) = refs.get(&spec_owned.vm_id)
                                && pinned_gen != &spec_owned.generation_id
                            {
                                let _ = store.release_ref(&spec_owned.vm_id);
                            }
                            break 'preflight;
                        } else {
                            drop(home_lock);
                            let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                "refusing to recycle warm VM '{}' in non-running state '{}'; wait for it to return to Running/Stopped or stop it explicitly",
                                spec_owned.vm_id, warm.state
                            ))));
                            return;
                        }
                    } else if inspection_confirmed_absent {
                        // Cold boot path: MUST hold EXCLUSIVE `.session.lock` BEFORE
                        // touching pins, launching `ensure_vm_for_owner`, opening
                        // transport, or entering any cold-boot rollback so no sibling
                        // can attach to a freshly-booted VM mid-initialization (P1-1)!
                        if home_lock.is_shared() {
                            drop(home_lock);
                            match HomeDiskLock::acquire_session(&spec_owned.layers.home_disk_path) {
                                Ok(excl) => {
                                    session_owner_token = excl.owner_token().map(str::to_string);
                                    home_lock = excl;
                                    // Re-inspect under exclusive ownership in case a sibling
                                    // finished cold-booting while we waited to upgrade!
                                    continue 'preflight;
                                }
                                Err(VmError::LockConflict(_))
                                    if !config.home_lock_wait_timeout.is_zero()
                                        && Instant::now() < lock_deadline =>
                                {
                                    let rem =
                                        lock_deadline.saturating_duration_since(Instant::now());
                                    tokio::select! {
                                        biased;
                                        _ = reply_tx.closed() => return,
                                        _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
                                    }
                                    home_lock = loop {
                                        if reply_tx.is_closed() {
                                            return;
                                        }
                                        match HomeDiskLock::acquire_session_shared(
                                            &spec_owned.layers.home_disk_path,
                                        ) {
                                            Ok(sh) => break sh,
                                            Err(VmError::LockConflict(_))
                                                if Instant::now() < lock_deadline =>
                                            {
                                                let rem2 = lock_deadline
                                                    .saturating_duration_since(Instant::now());
                                                tokio::select! {
                                                    biased;
                                                    _ = reply_tx.closed() => return,
                                                    _ = tokio::time::sleep(rem2.min(Duration::from_millis(100))) => {}
                                                }
                                            }
                                            Err(err) => {
                                                let _ = reply_tx.send(Err(err));
                                                return;
                                            }
                                        }
                                    };
                                    session_owner_token = None;
                                    continue 'preflight;
                                }
                                Err(VmError::LockConflict(_)) => {
                                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                                        "warm VM '{}' is busy with another session during cold boot; retry or select another account with `--account`",
                                        spec_owned.vm_id
                                    ))));
                                    return;
                                }
                                Err(err) => {
                                    let _ = reply_tx.send(Err(err));
                                    return;
                                }
                            }
                        }
                        // Hold `<home>.lock` atomically across stale-pin release and
                        // `ImagePin::acquire` so a direct-first VM can NEVER lose its
                        // generation pin or race in between!
                        if use_session_lock
                            && spec_owned
                                .layers
                                .home_disk_path
                                .parent()
                                .is_some_and(Path::is_dir)
                        {
                            match HomeDiskLock::acquire(&spec_owned.layers.home_disk_path) {
                                Ok(guard) => lifetime_pin_guard = Some(guard),
                                Err(err) => {
                                    drop(home_lock);
                                    let _ = reply_tx.send(Err(err));
                                    return;
                                }
                            }
                        }
                        if let Some(ref store) = image_store
                            && let Ok(refs) = store.list_refs()
                            && let Some(pinned_gen) = refs.get(&spec_owned.vm_id)
                            && pinned_gen != &spec_owned.generation_id
                        {
                            // Confirmed no live VM with this vm_id is running; release stale
                            // pin left by a prior warm VM before acquiring the new generation pin.
                            let _ = store.release_ref(&spec_owned.vm_id);
                        }
                        break 'preflight;
                    } else {
                        break 'preflight;
                    }
                }
            } else if use_session_lock {
                // Direct-mode launch (`BERTH_VM_NO_WARM=1`) against a daemon that
                // owns `<home>.lock` (P1-8): verify with the daemon AND acquire
                // `<home>.lock` temporarily across `ImagePin::acquire` + writable
                // rootfs cloning so direct mode can NEVER clobber a running/prewarming
                // warm VM's rootfs or generation pin (works across BOTH native OS
                // locks and WSL2 <-> Windows Named Pipe!).
                let inspect_backend = Arc::clone(&backend);
                let inspect_vm_id = spec_owned.vm_id.clone();
                let inspect_token = session_owner_token.clone();
                match tokio::task::spawn_blocking(move || {
                    inspect_backend
                        .inspect_warm_vm_for_owner(&inspect_vm_id, inspect_token.as_deref())
                })
                .await
                {
                    Ok(Ok(Some(warm)))
                        if warm.state.eq_ignore_ascii_case("Running")
                            || warm.state.eq_ignore_ascii_case("Prewarming") =>
                    {
                        drop(home_lock);
                        let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                            "warm VM '{}' is already {} on the host daemon; stop it with `berth vm stop` before launching with BERTH_VM_NO_WARM=1",
                            spec_owned.vm_id, warm.state
                        ))));
                        return;
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        drop(home_lock);
                        let _ = reply_tx.send(Err(err));
                        return;
                    }
                    Err(join_err) => {
                        drop(home_lock);
                        let _ = reply_tx.send(Err(VmError::Backend {
                            backend: backend.name(),
                            message: format!(
                                "direct-mode warm VM inspection task failed: {join_err}"
                            ),
                        }));
                        return;
                    }
                }
                if spec_owned
                    .layers
                    .home_disk_path
                    .parent()
                    .is_some_and(Path::is_dir)
                {
                    match HomeDiskLock::acquire(&spec_owned.layers.home_disk_path) {
                        Ok(guard) => lifetime_pin_guard = Some(guard),
                        Err(err) => {
                            drop(home_lock);
                            let _ = reply_tx.send(Err(err));
                            return;
                        }
                    }
                }
            }

            let image_pin = match image_store.as_ref() {
                Some(store) => {
                    match ImagePin::acquire(store, &spec_owned.vm_id, &spec_owned.generation_id) {
                        Ok(pin) => Some(pin),
                        Err(err) => {
                            drop(lifetime_pin_guard);
                            drop(home_lock);
                            let _ = reply_tx.send(Err(err));
                            return;
                        }
                    }
                }
                None => None,
            };
            if reply_tx.is_closed() {
                drop(lifetime_pin_guard);
                let resources =
                    VmResourceLease::new(home_lock, direct_session_lock, image_pin, None);
                if warm_reattach_candidate {
                    resources.detach_preserving_vm_resources();
                } else {
                    resources.release_confirmed();
                }
                return;
            }
            let mut ensure_spec = spec_owned.clone();
            let mut disposable_root_path: Option<PathBuf> = None;

            // For direct-boot `ext4` base images (no initrd), clone the immutable
            // Ed25519+SHA256-verified golden base image into a disposable per-VM
            // writable copy under `HomeDiskLock` ONLY when the backend does not
            // manage writable root cloning itself (i.e., direct AppleVz/Firecracker/
            // legacy HCS). Persistent host daemons (`berth-vmhost` / `unix_vmhost`)
            // clone natively ONLY on cold boot / recycle / pre-warm so warm attach
            // never copies or clobbers an open root disk.
            if !strategy.manages_writable_root_clone
                && ensure_spec.layers.effective_base_fs_format() == "ext4"
                && ensure_spec.layers.initrd_path.is_none()
                && ensure_spec.layers.base_layer_path.is_file()
            {
                #[cfg(unix)]
                if crate::vm::unix_vmhost::has_live_hypervisor_socket_in(&ensure_spec.runtime_dir) {
                    drop(lifetime_pin_guard);
                    let resources =
                        VmResourceLease::new(home_lock, direct_session_lock, image_pin, None);
                    resources.detach_preserving_vm_resources();
                    let _ = reply_tx.send(Err(VmError::LockConflict(format!(
                        "surviving hypervisor socket is active under '{}'; refusing to overwrite writable root clone for '{}'",
                        ensure_spec.runtime_dir.display(),
                        ensure_spec.vm_id
                    ))));
                    return;
                }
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
                        drop(lifetime_pin_guard);
                        let resources =
                            VmResourceLease::new(home_lock, direct_session_lock, image_pin, None);
                        resources.release_confirmed();
                        let _ = reply_tx.send(Err(err));
                        return;
                    }
                    Err(join_err) => {
                        drop(lifetime_pin_guard);
                        let resources =
                            VmResourceLease::new(home_lock, direct_session_lock, image_pin, None);
                        resources.release_confirmed();
                        let _ = reply_tx.send(Err(VmError::Backend {
                            backend: backend.name(),
                            message: format!("disposable rootfs clone task failed: {join_err}"),
                        }));
                        return;
                    }
                }
            }
            // Pin transition and any direct rootfs preparation are committed;
            // release `<home>.lock` right before handing off to the daemon's
            // `ensure_vm_for_owner` which acquires it while we still hold
            // EXCLUSIVE `.session.lock`!
            drop(lifetime_pin_guard);

            let mut resources = VmResourceLease::new(
                home_lock,
                direct_session_lock,
                image_pin,
                disposable_root_path,
            );

            // Boot or attach to warm VM on blocking pool while holding `resources`
            // + `_acct_guard` in this detached supervisor task (immune to caller
            // future cancellation!). Retry brief LockConflict (e.g. a just-detached
            // session tearing down its pipe) up to `lock_deadline`.
            let handle = loop {
                let ensure_backend = Arc::clone(&backend);
                let ensure_spec_attempt = ensure_spec.clone();
                let ensure_token = session_owner_token.clone();
                let ensure_join = tokio::task::spawn_blocking(move || {
                    ensure_backend
                        .ensure_vm_for_owner(&ensure_spec_attempt, ensure_token.as_deref())
                })
                .await;
                match ensure_join {
                    Ok(Ok(h)) => break h,
                    Ok(Err(VmError::LockConflict(_)))
                        if persistent_warm
                            && !config.home_lock_wait_timeout.is_zero()
                            && Instant::now() < lock_deadline =>
                    {
                        let rem = lock_deadline.saturating_duration_since(Instant::now());
                        tokio::select! {
                            biased;
                            _ = reply_tx.closed() => {
                                if warm_reattach_candidate {
                                    resources.detach_preserving_vm_resources();
                                } else {
                                    resources.release_confirmed();
                                }
                                return;
                            }
                            _ = tokio::time::sleep(rem.min(Duration::from_millis(100))) => {}
                        }
                    }
                    Ok(Err(err)) => {
                        let preserve_existing_warm = warm_reattach_candidate
                            || (persistent_warm
                                && (matches!(err, VmError::LockConflict(_))
                                    || read_unpreserved_projection_marker(
                                        &spec_owned.layers.home_disk_path,
                                    )
                                    .is_some()));
                        reconcile_failed_ensure_resources(
                            &backend,
                            &spec_owned,
                            &err,
                            preserve_existing_warm,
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
                        let preserve_existing_warm = warm_reattach_candidate
                            || (persistent_warm
                                && read_unpreserved_projection_marker(
                                    &spec_owned.layers.home_disk_path,
                                )
                                .is_some());
                        reconcile_failed_ensure_resources(
                            &backend,
                            &spec_owned,
                            &err,
                            preserve_existing_warm,
                            resources,
                            &retained,
                        )
                        .await;
                        let _ = reply_tx.send(Err(err));
                        return;
                    }
                }
            };

            // If caller cancelled while ensure_vm was in flight:
            // - For a reused persistent warm VM, detach cleanly without killing it.
            // - For a freshly cold-booted VM, force-kill and confirm termination
            //   BEFORE releasing HomeDiskLock and ImagePin!
            if reply_tx.is_closed() {
                if warm_reattach_candidate {
                    resources.detach_preserving_vm_resources();
                } else {
                    let _ = terminate_and_release_or_retain(
                        &backend,
                        &handle,
                        None,
                        false,
                        Duration::ZERO,
                        true,
                        resources,
                        &retained,
                        None,
                        true,
                    )
                    .await;
                }
                return;
            }

            let mut handle = handle;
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
                Ok(Err(err))
                    if warm_reattach_candidate
                        && matches!(
                            err,
                            VmError::LockConflict(_)
                                | VmError::SessionSync(_)
                                | VmError::InvalidConfig(_)
                                | VmError::HostUnsupported { .. }
                        ) =>
                {
                    // Protected errors (busy session, unpreserved data, config/host
                    // refusal) MUST preserve the live warm VM and its ref pin — NEVER
                    // fall through to forced termination!
                    resources.detach_preserving_vm_resources();
                    let _ = reply_tx.send(Err(err));
                    return;
                }
                Ok(Err(first_err)) if warm_reattach_candidate => {
                    // Fail closed if unresolved projection marker protects this warm VM.
                    if let Some(marker_reason) =
                        read_unpreserved_projection_marker(&spec_owned.layers.home_disk_path)
                    {
                        resources.detach_preserving_vm_resources();
                        let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                            "refusing self-heal force_kill on warm VM '{}' due to unresolved projection marker: {marker_reason}",
                            handle.vm_id
                        ))));
                        return;
                    }
                    // Upgrade to exclusive session lock FIRST, then affirmatively
                    // confirm the warm VM is idle, matches the exact `runtime_id`,
                    // and has no durable projection marker under exclusive ownership
                    // before self-healing via `force_kill`.
                    if let Err(err) = resources.try_upgrade_shared_home_lock() {
                        resources.detach_preserving_vm_resources();
                        let _ = reply_tx.send(Err(err));
                        return;
                    }
                    if let Some(marker_reason) =
                        read_unpreserved_projection_marker(&spec_owned.layers.home_disk_path)
                    {
                        resources.detach_preserving_vm_resources();
                        let _ = reply_tx.send(Err(VmError::SessionSync(format!(
                            "refusing self-heal force_kill on warm VM '{}' due to unresolved projection marker: {marker_reason}",
                            handle.vm_id
                        ))));
                        return;
                    }
                    session_owner_token = resources.session_owner_token().map(str::to_string);
                    let check_backend = Arc::clone(&backend);
                    let check_vm_id = handle.vm_id.clone();
                    let check_token = session_owner_token.clone();
                    let reinspect = tokio::task::spawn_blocking(move || {
                        check_backend
                            .inspect_warm_vm_for_owner(&check_vm_id, check_token.as_deref())
                    })
                    .await;
                    enum SelfHealAction {
                        ColdBootAlreadyAbsent,
                        ForceKillThenColdBoot,
                        Refuse(VmError),
                    }
                    let self_heal_action = match reinspect {
                        Ok(Ok(None)) => SelfHealAction::ColdBootAlreadyAbsent,
                        Ok(Ok(Some(w))) => {
                            let identity_and_idle_ok = w.activity_known
                                && w.active_connections == 0
                                && !w.has_unpreserved_projection
                                && !w.runtime_id.is_empty()
                                && w.runtime_id == handle.runtime_id;
                            if !identity_and_idle_ok {
                                SelfHealAction::Refuse(VmError::LockConflict(format!(
                                    "warm VM '{}' is busy, replaced, or activity could not be confirmed idle after transport error ({first_err}); preserving live VM",
                                    handle.vm_id
                                )))
                            } else if !backend.confirmed_single_session_vmhost() {
                                // Round 9/10 P1-1: On multi-session VM hosts (or whenever
                                // capability discovery could not affirmatively confirm a
                                // legacy single-session daemon), a crashed sibling may still
                                // have guest-side phantom recovery running inside
                                // `berth-guestd`'s reaper barrier without setting a host
                                // marker; prohibit automatic self-heal `force_kill` while the
                                // VM is live without explicit guest `__shutdown_ready__`!
                                SelfHealAction::Refuse(VmError::SessionSync(format!(
                                    "refusing automatic self-heal force_kill on live multi-session warm VM '{}' after transport error ({first_err}) without explicit guest shutdown confirmation; keeping VM alive to protect sibling recovery (use `berth vm stop --force` to discard)",
                                    handle.vm_id
                                )))
                            } else {
                                SelfHealAction::ForceKillThenColdBoot
                            }
                        }
                        Ok(Err(_)) | Err(_) => {
                            SelfHealAction::Refuse(VmError::LockConflict(format!(
                                "warm VM '{}' activity could not be confirmed after transport error ({first_err}); preserving live VM",
                                handle.vm_id
                            )))
                        }
                    };

                    match self_heal_action {
                        SelfHealAction::Refuse(err) => {
                            resources.detach_preserving_vm_resources();
                            let _ = reply_tx.send(Err(err));
                            return;
                        }
                        SelfHealAction::ColdBootAlreadyAbsent => {
                            tracing::warn!(
                                vm_id = %handle.vm_id,
                                error = %first_err,
                                "open_transport failed on warm VM that already exited; performing fresh cold boot"
                            );
                        }
                        SelfHealAction::ForceKillThenColdBoot => {
                            // Self-heal once if a single-session idle warm VM stopped responding on
                            // vsock: require confirmed force-kill before one fresh cold boot.
                            tracing::warn!(
                                vm_id = %handle.vm_id,
                                error = %first_err,
                                "open_transport failed on idle warm VM; recycling cleanly onto fresh cold boot"
                            );
                            let kill_backend = Arc::clone(&backend);
                            let kill_handle = handle.clone();
                            let kill_res = tokio::task::spawn_blocking(move || {
                                kill_backend.force_kill(&kill_handle)
                            })
                            .await;
                            match kill_res {
                                Ok(Ok(())) => {}
                                Ok(Err(kill_err)) => {
                                    resources.detach_preserving_vm_resources();
                                    let _ = reply_tx.send(Err(kill_err));
                                    return;
                                }
                                Err(join_err) => {
                                    resources.detach_preserving_vm_resources();
                                    let _ = reply_tx.send(Err(VmError::Backend {
                                        backend: backend.name(),
                                        message: format!(
                                            "force_kill retry task failed: {join_err}"
                                        ),
                                    }));
                                    return;
                                }
                            }
                        }
                    }
                    let cold_backend = Arc::clone(&backend);
                    let cold_spec = ensure_spec.clone();
                    let cold_token = session_owner_token.clone();
                    match tokio::task::spawn_blocking(move || {
                        cold_backend.ensure_vm_for_owner(&cold_spec, cold_token.as_deref())
                    })
                    .await
                    {
                        Ok(Ok(new_h)) => {
                            // Freshly cold-booted replacement VM is owned by this operation.
                            warm_reattach_candidate = false;
                            handle = new_h.clone();
                            let ob2 = Arc::clone(&backend);
                            let rt_h2 = tokio::runtime::Handle::current();
                            match tokio::task::spawn_blocking(move || {
                                let _enter = rt_h2.enter();
                                ob2.open_transport(&new_h)
                            })
                            .await
                            {
                                Ok(Ok(t)) => t,
                                Ok(Err(
                                    err @ (VmError::LockConflict(_) | VmError::SessionSync(_)),
                                )) => {
                                    resources.detach_preserving_vm_resources();
                                    let _ = reply_tx.send(Err(err));
                                    return;
                                }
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
                                        None,
                                        true,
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
                                        None,
                                        true,
                                    )
                                    .await;
                                    let _ = reply_tx.send(Err(VmError::Backend {
                                        backend: backend.name(),
                                        message: format!(
                                            "open_transport retry task failed: {join_err}"
                                        ),
                                    }));
                                    return;
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            reconcile_failed_ensure_resources(
                                &backend,
                                &spec_owned,
                                &err,
                                false,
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
                                message: format!("cold ensure_vm retry failed: {join_err}"),
                            };
                            reconcile_failed_ensure_resources(
                                &backend,
                                &spec_owned,
                                &err,
                                false,
                                resources,
                                &retained,
                            )
                            .await;
                            let _ = reply_tx.send(Err(err));
                            return;
                        }
                    }
                }
                Ok(Err(err @ (VmError::LockConflict(_) | VmError::SessionSync(_)))) => {
                    resources.detach_preserving_vm_resources();
                    let _ = reply_tx.send(Err(err));
                    return;
                }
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
                        None,
                        true,
                    )
                    .await;
                    let _ = reply_tx.send(Err(err));
                    return;
                }
                Err(join_err) => {
                    if warm_reattach_candidate {
                        resources.detach_preserving_vm_resources();
                    } else {
                        let _ = terminate_and_release_or_retain(
                            &backend,
                            &handle,
                            None,
                            false,
                            Duration::ZERO,
                            true,
                            resources,
                            &retained,
                            None,
                            true,
                        )
                        .await;
                    }
                    let _ = reply_tx.send(Err(VmError::Backend {
                        backend: backend.name(),
                        message: format!("open_transport task failed: {join_err}"),
                    }));
                    return;
                }
            };

            if reply_tx.is_closed() {
                if warm_reattach_candidate {
                    transport.close().await;
                    resources.detach_preserving_vm_resources();
                } else {
                    let _ = terminate_and_release_or_retain(
                        &backend,
                        &handle,
                        Some(&transport),
                        false,
                        Duration::ZERO,
                        true,
                        resources,
                        &retained,
                        None,
                        true,
                    )
                    .await;
                }
                return;
            }

            // Downgrade Exclusive -> Shared ONLY AFTER `open_transport` +
            // admission checks succeed, failing closed if the OS downgrade fails
            // (P1-1 + P2-2).
            if multi_session_vmhost && let Err(err) = resources.downgrade_home_lock_to_shared() {
                transport.close().await;
                if !warm_reattach_candidate && resources.has_confirmed_exclusive_home_lock() {
                    let _ = terminate_and_release_or_retain(
                        &backend,
                        &handle,
                        None,
                        false,
                        Duration::ZERO,
                        true,
                        resources,
                        &retained,
                        None,
                        true,
                    )
                    .await;
                } else {
                    resources.detach_preserving_vm_resources();
                }
                let _ = reply_tx.send(Err(err));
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

            // If caller dropped receiver in the narrow window after is_closed():
            // - For a reused warm VM, detach preserving live VM, marker, and ref pin.
            // - For a newly booted VM, tear down cleanly before releasing resources.
            if reply_tx.send(Ok(lease)).is_err() {
                let maybe_entry = vms
                    .lock()
                    .expect("vms lock poisoned")
                    .remove(&spec_owned.account_key);
                if let Some(entry) = maybe_entry {
                    if warm_reattach_candidate {
                        entry.transport.close().await;
                        entry.resources.detach_preserving_vm_resources();
                    } else {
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
            self.retry_retained_supervised(account_key, acct_guard)
                .await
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

    /// Detaches from all active VMs managed by a persistent host daemon
    /// (`berth-vmhost.exe` on Windows/WSL2 or `berth vm service run` on macOS/Linux)
    /// WITHOUT sending `ControlMessage::Shutdown` or powering off the Micro-VM.
    ///
    /// Guarantees:
    /// - Closes only the client-side `GuestTransport` (causing `berth-guestd` to
    ///   call `sync_fs()` and return to `VsockListener::accept()`).
    /// - Releases `HomeDiskLock` so the next sequential CLI launch immediately
    ///   reattaches without false lock conflicts.
    /// - Preserves `refs/<vm_id>.ref` on disk (protecting the running warm VM's
    ///   generation from `berth vm gc`) and preserves any writable rootfs clone.
    /// - If a VM's transport crashed/closed unexpectedly (with zero unresolved
    ///   projections), tears it down cleanly so a broken VM never lingers.
    pub async fn detach_all_warm(&self) -> Result<usize, VmError> {
        self.drain_pending_acquires().await;
        let accounts: Vec<String> = {
            self.vms
                .lock()
                .expect("vms lock poisoned")
                .keys()
                .cloned()
                .collect()
        };
        let mut detached = 0usize;
        for acct in accounts {
            let acct_lock = self.account_lock(&acct);
            let acct_guard = acct_lock.lock_owned().await;
            let entry = {
                let mut vms = self.vms.lock().expect("vms lock poisoned");
                vms.remove(&acct)
            };
            let Some(entry) = entry else {
                drop(acct_guard);
                continue;
            };

            let unresolved = entry.transport.projection_unresolved()
                || entry.transport.unpreserved_data_refusal().is_some();
            if unresolved {
                // NEVER drop transport when projection recovery is unresolved: closing
                // vsock resets GuestDaemon's per-connection phantom registry and risks
                // losing volatile session turns. Restore the entry and fail closed so
                // the caller runs the full confirmed drain/recovery shutdown path.
                let vm_id = entry.handle.vm_id.clone();
                self.vms
                    .lock()
                    .expect("vms lock poisoned")
                    .insert(acct, entry);
                drop(acct_guard);
                return Err(VmError::SessionSync(format!(
                    "refusing warm detach for '{vm_id}' while host projection recovery is unresolved"
                )));
            }
            if entry.transport.is_closed() {
                let _ = self
                    .teardown_vm_entry_supervised(entry, false, acct_guard)
                    .await;
                continue;
            }

            entry.transport.close().await;
            entry.resources.detach_preserving_vm_resources();
            drop(acct_guard);
            detached += 1;
        }
        Ok(detached)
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
        let in_flight: Vec<(
            VmHandle,
            Option<GuestTransport>,
            Option<PathBuf>,
            Arc<tokio::sync::RwLock<bool>>,
        )> = self
            .in_flight_handles
            .lock()
            .expect("in_flight_handles lock poisoned")
            .values()
            .cloned()
            .collect();
        for (handle, opt_transport, opt_home_disk, exclusive_confirmed) in in_flight {
            // Acquire the ownership read guard FIRST, then validate BOTH durable marker
            // and transport protection under that guard so a concurrent teardown cannot
            // publish protection and upgrade between our checks and guard acquisition!
            let excl_guard = Arc::clone(&exclusive_confirmed).read_owned().await;
            if !*excl_guard {
                if first_err.is_none() {
                    first_err = Some(VmError::LockConflict(format!(
                        "refusing force_kill for VM '{}' without confirmed exclusive session ownership",
                        handle.vm_id
                    )));
                }
                continue;
            }
            if let Some(ref home_disk) = opt_home_disk
                && let Some(marker_reason) = read_unpreserved_projection_marker(home_disk)
                && !opt_transport
                    .as_ref()
                    .is_some_and(|t| t.shutdown_confirmed_ready())
            {
                if first_err.is_none() {
                    first_err = Some(VmError::SessionSync(format!(
                        "refusing force_kill for VM '{}' while durable projection recovery marker is active ({marker_reason})",
                        handle.vm_id
                    )));
                }
                continue;
            }
            if !self.backend.confirmed_single_session_vmhost()
                && !opt_transport
                    .as_ref()
                    .is_some_and(|t| t.shutdown_confirmed_ready())
            {
                if first_err.is_none() {
                    first_err = Some(VmError::SessionSync(format!(
                        "refusing force_kill for shared multi-session VM '{}' without explicit guest `__shutdown_ready__` confirmation",
                        handle.vm_id
                    )));
                }
                continue;
            }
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
                if tr.projection_unresolved() && !tr.shutdown_confirmed_ready() {
                    if first_err.is_none() {
                        first_err = Some(VmError::SessionSync(format!(
                            "refusing force_kill for VM '{}' while session projection drain/recovery is still unresolved",
                            handle.vm_id
                        )));
                    }
                    continue;
                }
                if let Some(reason) = tr.shutdown_busy_refusal() {
                    if first_err.is_none() {
                        first_err = Some(VmError::LockConflict(format!(
                            "refusing force_kill for shared VM '{}' with active sibling clients ({reason})",
                            handle.vm_id
                        )));
                    }
                    continue;
                }
            }
            let b = Arc::clone(&self.backend);
            let home_disk_bg = opt_home_disk.clone();
            let transport_bg = opt_transport.clone();
            let kill_res = tokio::task::spawn_blocking(move || {
                let _excl_guard = excl_guard;
                // Revalidate BOTH durable marker and transport protection immediately
                // before invoking `force_kill` inside the blocking closure so a delayed
                // queued kill can NEVER bypass newly arrived guest refusals or markers!
                if let Some(ref home_disk) = home_disk_bg
                    && let Some(marker_reason) = read_unpreserved_projection_marker(home_disk)
                    && !transport_bg
                        .as_ref()
                        .is_some_and(|t| t.shutdown_confirmed_ready())
                {
                    return Err(VmError::SessionSync(format!(
                        "refusing force_kill for VM '{}' while durable projection recovery marker is active ({marker_reason})",
                        handle.vm_id
                    )));
                }
                if !b.confirmed_single_session_vmhost()
                    && !transport_bg
                        .as_ref()
                        .is_some_and(|t| t.shutdown_confirmed_ready())
                {
                    return Err(VmError::SessionSync(format!(
                        "refusing force_kill for shared multi-session VM '{}' without explicit guest `__shutdown_ready__` confirmation",
                        handle.vm_id
                    )));
                }
                if let Some(ref tr) = transport_bg {
                    if let Some(reason) = tr.unpreserved_data_refusal() {
                        return Err(VmError::SessionSync(format!(
                            "refusing force_kill for VM '{}' while unpreserved session data remains in volatile guest tmpfs ({reason})",
                            handle.vm_id
                        )));
                    }
                    if tr.projection_unresolved() && !tr.shutdown_confirmed_ready() {
                        return Err(VmError::SessionSync(format!(
                            "refusing force_kill for VM '{}' while session projection drain/recovery is still unresolved",
                            handle.vm_id
                        )));
                    }
                    if let Some(reason) = tr.shutdown_busy_refusal() {
                        return Err(VmError::LockConflict(format!(
                            "refusing force_kill for shared VM '{}' with active sibling clients ({reason})",
                            handle.vm_id
                        )));
                    }
                }
                b.force_kill(&handle)
            })
            .await;
            match kill_res {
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
                let res = self
                    .teardown_vm_entry_supervised_mode(
                        entry,
                        false,
                        Duration::ZERO,
                        true,
                        acct_guard,
                    )
                    .await;
                match res {
                    Ok(()) => count += 1,
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            } else {
                let cleared = self.retry_retained_supervised(&acct, acct_guard).await;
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
        self.teardown_vm_entry_supervised_mode(
            entry,
            fstrim,
            self.config.shutdown_grace,
            false,
            acct_guard,
        )
        .await
    }

    async fn retry_retained_supervised(
        &self,
        account_key: &str,
        acct_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<bool, VmError> {
        let backend = Arc::clone(&self.backend);
        let retained = Arc::clone(&self.retained_unconfirmed);
        let acct = account_key.to_string();
        // Cancellation-safe detached supervisor: even if the caller (`force_shutdown_all`
        // or `shutdown_account`) drops this future mid-kill, the supervisor holds
        // `acct_guard` and `RetainedUnconfirmedVm.resources` through completion.
        let handle = tokio::spawn(async move {
            let _acct_guard = acct_guard;
            retry_retained_for_account(&backend, &retained, &acct).await
        });
        handle.await.map_err(|e| VmError::Backend {
            backend: self.backend.name(),
            message: format!("retained VM retry supervisor failed: {e}"),
        })?
    }

    async fn teardown_vm_entry_supervised_mode(
        &self,
        entry: ManagedAccountVm,
        fstrim: bool,
        grace: Duration,
        force_only: bool,
        acct_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(), VmError> {
        let backend = Arc::clone(&self.backend);
        let retained = Arc::clone(&self.retained_unconfirmed);
        let in_flight = Arc::clone(&self.in_flight_handles);
        let vm_id = entry.handle.vm_id.clone();
        let home_disk = entry.resources.home_disk_path().map(Path::to_path_buf);
        let excl_flag = Arc::new(tokio::sync::RwLock::new(
            entry.resources.has_confirmed_exclusive_home_lock(),
        ));
        in_flight
            .lock()
            .expect("in_flight_handles lock poisoned")
            .insert(
                vm_id.clone(),
                (
                    entry.handle.clone(),
                    Some(entry.transport.clone()),
                    home_disk,
                    Arc::clone(&excl_flag),
                ),
            );

        // Cancellation-safe detached teardown supervisor: even if the caller drops
        // this future mid-shutdown (including `force_shutdown_all`), the supervisor
        // holds `acct_guard`, `HomeDiskLock`, and `ImagePin` until termination is
        // confirmed (or retained on failure), clears `excl_flag`, and cleans
        // `in_flight_handles`.
        let handle = tokio::spawn(async move {
            let _acct_guard = acct_guard;
            let res = terminate_and_release_or_retain(
                &backend,
                &entry.handle,
                Some(&entry.transport),
                fstrim,
                grace,
                force_only,
                entry.resources,
                &retained,
                Some(&excl_flag),
                false,
            )
            .await;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminationOutcome {
    GracefulConfirmed,
    Forced,
}

#[allow(clippy::too_many_arguments)]
async fn terminate_vm_confirmed(
    backend: &Arc<dyn VmBackend>,
    handle: &VmHandle,
    transport: Option<&GuestTransport>,
    fstrim: bool,
    grace: Duration,
    force_only: bool,
    session_owner_token: Option<&str>,
    durable_projection_marker: Option<&str>,
    require_guest_shutdown_confirm: bool,
) -> Result<TerminationOutcome, VmError> {
    if (durable_projection_marker.is_some() || require_guest_shutdown_confirm)
        && (force_only || transport.is_none() || transport.is_some_and(|t| t.is_closed()))
        && !transport.is_some_and(|t| t.shutdown_confirmed_ready())
    {
        return Err(VmError::SessionSync(match durable_projection_marker {
            Some(marker_reason) => format!(
                "refusing to terminate VM '{}' without explicit guest shutdown confirmation while unresolved projection marker is active: {marker_reason}",
                handle.vm_id
            ),
            None => format!(
                "refusing to terminate shared multi-session VM '{}' without explicit guest `__shutdown_ready__` confirmation; VM kept alive to protect sibling recovery",
                handle.vm_id
            ),
        }));
    }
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
        if let Some(reason) = tr.shutdown_busy_refusal() {
            return Err(VmError::LockConflict(format!(
                "refusing to terminate shared VM '{}' while sibling clients are connected ({reason})",
                handle.vm_id
            )));
        }
    }
    // R7 P1-02: Preflight host-side shutdown capability BEFORE sending guest
    // `ControlMessage::Shutdown` so a legacy VM host lacking runtime-bound
    // shutdown never leaves a partially stopped guest!
    {
        let pb = Arc::clone(backend);
        let ph = handle.clone();
        tokio::task::spawn_blocking(move || pb.preflight_shutdown_capability(&ph, force_only))
            .await
            .map_err(|e| VmError::Backend {
                backend: backend.name(),
                message: format!("shutdown capability preflight task failed: {e}"),
            })??;
    }
    if let Some(tr) = transport
        && !tr.is_closed()
    {
        if !force_only {
            // R10-P2-02: Apply the same StreamReady-bound shutdown authorization
            // guard used by warm recycling and `berth vm stop` before sending
            // irreversible guest `ControlMessage::Shutdown`!
            if !handle.runtime_id.trim().is_empty() && !tr.supports_runtime_bound_shutdown() {
                return Err(VmError::Backend {
                    backend: backend.name(),
                    message: format!(
                        "refusing to shut down VM '{}': connected vmhost relay did not advertise `runtime_bound_shutdown` in StreamReady; upgrade berth-vmhost first",
                        handle.vm_id
                    ),
                });
            }
            // Coordinate deadlines so host wait ALWAYS outlasts guest session
            // draining (6s) + phantom reaper barrier (13s) + recovery I/O
            // + fstrim + /home/dev unmount + explicit `__shutdown_ready__`.
            // On shared multi-session VM hosts, a crashed sibling may still have
            // guest-side phantom recovery running inside `berth-guestd`'s reaper
            // barrier without setting this client's local `projection_unresolved`
            // flag or writing a host marker; require explicit `__shutdown_ready__`!
            let require_affirmative_shutdown = (tr.projection_unresolved()
                || durable_projection_marker.is_some()
                || require_guest_shutdown_confirm)
                && !tr.shutdown_confirmed_ready();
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
                let drain_wait = if require_affirmative_shutdown {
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
                if require_affirmative_shutdown {
                    // Require EXPLICIT affirmative `__shutdown_ready__` confirmation!
                    // Unexpected EOF, transport error, refusal, or timeout ALL fail closed!
                    match tr
                        .wait_for_shutdown_confirmed_or_refused_outcome(drain_wait)
                        .await
                    {
                        Ok(()) => {
                            let post_confirm_wait = if backend.name() == "fake" {
                                Duration::from_millis(150)
                            } else {
                                Duration::from_secs(3)
                            };
                            let _ = tr.wait_for_closed(post_confirm_wait).await;
                        }
                        Err(ShutdownWaitError::VmBusy(reason)) => {
                            return Err(VmError::LockConflict(format!(
                                "refusing to terminate shared VM '{}' while sibling clients are connected ({reason})",
                                handle.vm_id
                            )));
                        }
                        Err(
                            ShutdownWaitError::UnpreservedData(reason)
                            | ShutdownWaitError::Unconfirmed(reason),
                        ) => {
                            return Err(VmError::SessionSync(format!(
                                "refusing to terminate VM '{}' while session projection recovery is unresolved ({reason}); VM kept alive to protect volatile tmpfs",
                                handle.vm_id
                            )));
                        }
                    }
                } else {
                    match tr
                        .wait_for_closed_or_shutdown_refused_outcome(drain_wait)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                vm_id = %handle.vm_id,
                                wait_ms = drain_wait.as_millis() as u64,
                                "guest did not close control transport before shutdown drain deadline; closing transport"
                            );
                        }
                        Err(ShutdownWaitError::VmBusy(reason)) => {
                            return Err(VmError::LockConflict(format!(
                                "refusing to terminate shared VM '{}' while sibling clients are connected ({reason})",
                                handle.vm_id
                            )));
                        }
                        Err(
                            ShutdownWaitError::UnpreservedData(reason)
                            | ShutdownWaitError::Unconfirmed(reason),
                        ) => {
                            return Err(VmError::SessionSync(format!(
                                "guest refused Shutdown for VM '{}' to protect unpreserved volatile session data ({reason}); VM kept alive for manual recovery",
                                handle.vm_id
                            )));
                        }
                    }
                }
            } else if require_affirmative_shutdown {
                return Err(VmError::SessionSync(format!(
                    "failed delivering Shutdown to VM '{}' while affirmative guest shutdown confirmation is required; keeping VM alive to protect volatile tmpfs",
                    handle.vm_id
                )));
            }
        }
        tr.close().await;
    }

    // Ironclad final invariant immediately before ANY backend shutdown or
    // force_kill: independently of transport closure races, unresolved
    // projections (live OR durable marker) and shared multi-session VMs REQUIRE
    // explicit guest `__shutdown_ready__`!
    if (durable_projection_marker.is_some() || require_guest_shutdown_confirm)
        && !transport.is_some_and(|t| t.shutdown_confirmed_ready())
    {
        return Err(VmError::SessionSync(format!(
            "refusing backend termination of VM '{}' because explicit guest `__shutdown_ready__` confirmation was not received; VM kept alive to protect volatile tmpfs",
            handle.vm_id
        )));
    }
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
        let tok = session_owner_token.map(str::to_string);
        match tokio::task::spawn_blocking(move || {
            b.shutdown_graceful_outcome_for_owner(&h, fstrim, grace, tok.as_deref())
        })
        .await
        {
            Ok(Ok(ShutdownOutcome::Graceful)) => return Ok(TerminationOutcome::GracefulConfirmed),
            Ok(Ok(ShutdownOutcome::Forced)) => return Ok(TerminationOutcome::Forced),
            // NEVER escalate an active-session conflict (`LockConflict` / `E_VM_BUSY`)
            // or unpreserved-data refusal (`SessionSync`) to `force_kill` (P1-2)!
            Ok(Err(err @ (VmError::LockConflict(_) | VmError::SessionSync(_)))) => {
                return Err(err);
            }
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
        Ok(Ok(())) => Ok(TerminationOutcome::Forced),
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

/// Preservation reason plus whether it represents a fresh transport incident
/// that should be persisted (as opposed to an already-existing durable marker
/// that must be preserved verbatim without re-wrapping).
struct PreservationReason {
    reason: String,
    should_persist: bool,
}

fn unresolved_projection_reason_for_preservation(
    vm_id: &str,
    transport: Option<&GuestTransport>,
    home_disk: Option<&Path>,
    context_err: &VmError,
) -> Option<PreservationReason> {
    if let Some(reason) = transport.and_then(GuestTransport::unpreserved_data_refusal) {
        return Some(PreservationReason {
            reason,
            should_persist: true,
        });
    }
    let existing = home_disk.and_then(read_unpreserved_projection_marker_info);
    if transport.is_some_and(|t| t.projection_unresolved() && !t.shutdown_confirmed_ready()) {
        // If an earlier durable marker already recorded a specific incident,
        // preserve that original marker verbatim instead of overwriting it
        // with a generic lock-contention wrapper.
        if let Some(marker) = existing {
            return Some(PreservationReason {
                reason: marker.display_reason(),
                should_persist: false,
            });
        }
        return Some(PreservationReason {
            reason: format!(
                "unresolved session projection recovery for VM '{vm_id}' while relinquishing shared ownership ({context_err})"
            ),
            should_persist: true,
        });
    }
    existing.map(|marker| PreservationReason {
        reason: marker.display_reason(),
        should_persist: false,
    })
}

#[allow(clippy::too_many_arguments)]
async fn terminate_and_release_or_retain(
    backend: &Arc<dyn VmBackend>,
    handle: &VmHandle,
    transport: Option<&GuestTransport>,
    fstrim: bool,
    grace: Duration,
    force_only: bool,
    mut resources: VmResourceLease,
    retained: &Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
    exclusive_confirmed: Option<&Arc<tokio::sync::RwLock<bool>>>,
    unpublished_cold_rollback: bool,
) -> Result<(), VmError> {
    let home_disk = resources.home_disk_path().map(Path::to_path_buf);
    let runtime_id_opt =
        (!handle.runtime_id.trim().is_empty()).then_some(handle.runtime_id.as_str());

    // Publish durable unresolved-projection protection BEFORE `try_upgrade_shared_home_lock`
    // momentarily releases the shared lock so NO concurrent sibling can acquire exclusive
    // ownership and run `force_kill` in the unlock-then-lock window (Round 5 P1-2)!
    // If durable marker publication fails while we only hold a shared lock, DO NOT drop
    // the shared lock via `try_upgrade_shared_home_lock` — retain the live shared lock +
    // resources fail-closed in `retained` so no sibling can acquire exclusive ownership!
    if let Some(ref home_path) = home_disk
        && let Some(tr) = transport
        && (tr.unpreserved_data_refusal().is_some()
            || (tr.projection_unresolved() && !tr.shutdown_confirmed_ready()))
    {
        let existing_marker = read_unpreserved_projection_marker_info(home_path);
        let fresh_refusal = tr.unpreserved_data_refusal();
        let pre_reason = fresh_refusal.clone().unwrap_or_else(|| {
            format!(
                "unresolved session projection recovery for VM '{}'",
                handle.vm_id
            )
        });
        let should_write =
            should_persist_unpreserved_marker_for_runtime(existing_marker.as_ref(), runtime_id_opt)
                && (existing_marker.is_none() || fresh_refusal.is_some());
        if should_write
            && let Err(m_err) = write_unpreserved_projection_marker_with_runtime(
                home_path,
                &handle.vm_id,
                runtime_id_opt,
                &pre_reason,
            )
        {
            tracing::error!(
                vm_id = %handle.vm_id,
                error = %m_err,
                "pre-upgrade durable projection marker write failed; retaining shared lock and VM protection without attempting lock upgrade"
            );
            if let Some(flag) = exclusive_confirmed {
                *flag.write().await = false;
            }
            retained
                .lock()
                .expect("retained_unconfirmed lock poisoned")
                .insert(
                    handle.vm_id.clone(),
                    RetainedUnconfirmedVm {
                        account_key: handle.account_key.clone(),
                        handle: handle.clone(),
                        resources,
                        protected_unpreserved_reason: Some(pre_reason.clone()),
                        unpublished_cold_rollback: false,
                    },
                );
            tr.close().await;
            return Err(VmError::SessionSync(pre_reason));
        }
    }

    // Round 11 P1-1: Track unpublished cold-boot rollback explicitly instead of
    // inferring from lock mode! Even if an exclusive lock was held (e.g. after a
    // transient initial capability probe failure), ANY previously running or
    // published VM on a non-confirmed-single-session backend MUST receive
    // explicit guest `__shutdown_ready__` confirmation before termination.
    let require_guest_shutdown_confirm =
        !backend.confirmed_single_session_vmhost() && !unpublished_cold_rollback;

    // Require confirmed exclusive lock ownership before ANY automatic teardown
    // or destructive rollback (both `force_only == false` AND `force_only == true`, P1-1).
    if let Err(err) = resources.try_upgrade_shared_home_lock() {
        if let Some(flag) = exclusive_confirmed {
            *flag.write().await = false;
        }
        // Persist unresolved-projection recovery state BEFORE closing transport or
        // relinquishing ownership (P1-10)!
        if let Some(pres) = unresolved_projection_reason_for_preservation(
            &handle.vm_id,
            transport,
            home_disk.as_deref(),
            &err,
        ) {
            if pres.should_persist
                && let Some(ref home_path) = home_disk
                && should_persist_unpreserved_marker_for_runtime(
                    read_unpreserved_projection_marker_info(home_path).as_ref(),
                    runtime_id_opt,
                )
                && let Err(m_err) = write_unpreserved_projection_marker_with_runtime(
                    home_path,
                    &handle.vm_id,
                    runtime_id_opt,
                    &pres.reason,
                )
            {
                tracing::error!(
                    vm_id = %handle.vm_id,
                    error = %m_err,
                    "durable projection marker write failed during lock-contention teardown; retaining VM protection in memory"
                );
            }
            retained
                .lock()
                .expect("retained_unconfirmed lock poisoned")
                .insert(
                    handle.vm_id.clone(),
                    RetainedUnconfirmedVm {
                        account_key: handle.account_key.clone(),
                        handle: handle.clone(),
                        resources,
                        protected_unpreserved_reason: Some(pres.reason.clone()),
                        unpublished_cold_rollback: false,
                    },
                );
            if let Some(tr) = transport {
                tr.close().await;
            }
            return Err(VmError::SessionSync(pres.reason));
        }
        if let Some(tr) = transport {
            tr.close().await;
        }
        resources.detach_preserving_vm_resources();
        return Err(err);
    }
    if let Some(flag) = exclusive_confirmed {
        *flag.write().await = true;
    }

    let owner_token = resources.session_owner_token().map(str::to_string);
    let durable_marker_info = home_disk
        .as_deref()
        .and_then(read_unpreserved_projection_marker_info);
    let durable_marker = durable_marker_info
        .as_ref()
        .map(UnpreservedProjectionMarker::display_reason);
    let term_res = terminate_vm_confirmed(
        backend,
        handle,
        transport,
        fstrim,
        grace,
        force_only,
        owner_token.as_deref(),
        durable_marker.as_deref(),
        require_guest_shutdown_confirm,
    )
    .await;

    // Revoke in-flight exclusivity BEFORE releasing, detaching, or transferring
    // `resources` so a delayed `force_shutdown_all` can NEVER invoke `force_kill`
    // after exclusive lock ownership has ended (or been moved into `retained`).
    if let Some(flag) = exclusive_confirmed {
        *flag.write().await = false;
    }

    match term_res {
        Ok(outcome) => {
            if let Some(ref home_path) = home_disk {
                // Only clear an existing durable marker after BOTH explicit guest
                // `__shutdown_ready__` AND graceful backend shutdown (never after
                // fallback `force_kill`), and ONLY when the marker's `runtime_id`
                // matches this live VM (preserving unbound historical markers!).
                let clear_allowed = match durable_marker_info.as_ref() {
                    None => false,
                    Some(m) if m.unreadable => false,
                    Some(m) => {
                        outcome == TerminationOutcome::GracefulConfirmed
                            && m.runtime_id.as_deref().is_some()
                            && m.runtime_id.as_deref() == runtime_id_opt
                            && transport.is_some_and(|t| t.shutdown_confirmed_ready())
                    }
                };
                if clear_allowed {
                    clear_unpreserved_projection_marker(home_path);
                }
            }
            resources.release_confirmed();
            Ok(())
        }
        Err(err @ VmError::LockConflict(_)) => {
            // Active-session / `E_VM_BUSY` conflict: NEVER retain for future
            // `force_kill` escalation (P1-2); still persist unresolved projection
            // recovery state if present (P1-10) before detaching!
            if let Some(pres) = unresolved_projection_reason_for_preservation(
                &handle.vm_id,
                transport,
                home_disk.as_deref(),
                &err,
            ) {
                if pres.should_persist
                    && let Some(ref home_path) = home_disk
                    && should_persist_unpreserved_marker_for_runtime(
                        read_unpreserved_projection_marker_info(home_path).as_ref(),
                        runtime_id_opt,
                    )
                    && let Err(m_err) = write_unpreserved_projection_marker_with_runtime(
                        home_path,
                        &handle.vm_id,
                        runtime_id_opt,
                        &pres.reason,
                    )
                {
                    tracing::error!(
                        vm_id = %handle.vm_id,
                        error = %m_err,
                        "durable projection marker write failed during busy shutdown; retaining VM protection in memory"
                    );
                }
                retained
                    .lock()
                    .expect("retained_unconfirmed lock poisoned")
                    .insert(
                        handle.vm_id.clone(),
                        RetainedUnconfirmedVm {
                            account_key: handle.account_key.clone(),
                            handle: handle.clone(),
                            resources,
                            protected_unpreserved_reason: Some(pres.reason.clone()),
                            unpublished_cold_rollback: false,
                        },
                    );
                if let Some(tr) = transport {
                    tr.close().await;
                }
                return Err(VmError::SessionSync(pres.reason));
            }
            if let Some(tr) = transport {
                tr.close().await;
            }
            resources.detach_preserving_vm_resources();
            Err(err)
        }
        Err(err) => {
            let protected_unpreserved_reason = match &err {
                VmError::SessionSync(msg) => {
                    // Never overwrite a historical/unreadable/different-runtime durable
                    // marker OR re-wrap an existing marker with an outer error string.
                    let fresh_refusal =
                        transport.and_then(GuestTransport::unpreserved_data_refusal);
                    if let Some(ref home_path) = home_disk
                        && should_persist_unpreserved_marker_for_runtime(
                            durable_marker_info.as_ref(),
                            runtime_id_opt,
                        )
                    {
                        let persist_reason = if let Some(ref refusal) = fresh_refusal {
                            Some(refusal.as_str())
                        } else if durable_marker_info.is_none() {
                            Some(msg.as_str())
                        } else {
                            None
                        };
                        if let Some(reason_to_write) = persist_reason
                            && let Err(m_err) = write_unpreserved_projection_marker_with_runtime(
                                home_path,
                                &handle.vm_id,
                                runtime_id_opt,
                                reason_to_write,
                            )
                        {
                            tracing::error!(
                                vm_id = %handle.vm_id,
                                error = %m_err,
                                "durable projection marker write failed; VM retained alive in memory"
                            );
                        }
                    }
                    Some(msg.clone())
                }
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
                        unpublished_cold_rollback,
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
        None,
        false,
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
    preserve_existing_warm: bool,
    resources: VmResourceLease,
    retained: &Arc<StdMutex<HashMap<String, RetainedUnconfirmedVm>>>,
) {
    // NEVER construct a synthetic handle or force_kill an existing warm VM (e.g.
    // if registry persistence failed during warm reattachment or a projection
    // marker protects the live VM): detach while preserving live VM & ref pin!
    if preserve_existing_warm {
        resources.detach_preserving_vm_resources();
        return;
    }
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

    // Round 12/13 P1-1/P1-2: On daemon-backed or non-confirmed-single-session
    // backends, an inconclusive/timed-out `ensure_vm` provides NO verified
    // `runtime_id` and the daemon's cold-boot RPC may STILL be executing before
    // registration (when `inspect` would return `Ok(None)`), or a replacement
    // VM B may already be running. ALWAYS fail closed by preserving generation
    // pins and disposable resources via `detach_preserving_vm_resources()`
    // without ever issuing an unverified empty-runtime `force_kill`!
    if backend.owns_vm_lifetime_disk_lock() || !backend.confirmed_single_session_vmhost() {
        resources.detach_preserving_vm_resources();
        return;
    }

    let synthetic_handle = VmHandle {
        vm_id: spec.vm_id.clone(),
        account_key: spec.account_key.clone(),
        backend_name: backend.name().to_string(),
        generation_id: spec.generation_id.clone(),
        runtime_id: String::new(),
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
        None,
        true,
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
            None,
            item.unpublished_cold_rollback,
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
