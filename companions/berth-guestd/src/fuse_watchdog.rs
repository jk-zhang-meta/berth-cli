//! Zero `D-state` hang defense for guest FUSE mounts.
//!
//! Tracks mounted FUSE connection IDs per `(session_id, mount_id)` by reading
//! `/proc/self/mountinfo` and `/sys/fs/fuse/connections/<id>`. On
//! `RevokeGrant { force_abort_fuse: true }` or host transport disconnect, the
//! watchdog writes `"1"` to `<fusectl_root>/<conn_id>/abort` FIRST (unblocking
//! any in-flight kernel FUSE requests immediately) and then performs a lazy
//! detach unmount.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tracing::{info, warn};

use crate::init::{
    GUEST_WORKSPACE_DIR, GUEST_WORKSTATION_MNT_DIR, GuestOsOps, InitError, PROC_MOUNTINFO_PATH,
};

/// Errors produced by [`FuseWatchdog`].
#[derive(Debug, Error)]
pub enum FuseWatchdogError {
    #[error("failed to read mountinfo {path}: {source}")]
    ReadMountinfo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to abort FUSE connection {conn_id} at {path}: {source}")]
    AbortWrite {
        conn_id: u64,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to scan fusectl directory {path}: {source}")]
    ScanFusectl {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unmount failed: {0}")]
    Umount(#[from] InitError),
}

/// Parsed FUSE mount entry from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseMountInfo {
    pub kernel_mount_id: u64,
    pub conn_id: u64,
    pub mount_point: PathBuf,
    pub fstype: String,
    pub source: String,
}

/// Tracked FUSE mount associated with `(session_id, mount_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedFuseMount {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub conn_id: Option<u64>,
    pub namespace_pid: Option<u32>,
    pub namespace_path: Option<PathBuf>,
}

/// Result of revoking a single FUSE mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeOutcome {
    pub found: bool,
    pub conn_id: Option<u64>,
    pub aborted: bool,
    pub detached: bool,
}

/// Per-mount report emitted by [`FuseWatchdog::abort_all_on_disconnect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectAbortReport {
    pub session_id: String,
    pub mount_id: String,
    pub mount_point: PathBuf,
    pub conn_id: Option<u64>,
    pub aborted: bool,
    pub detached: bool,
    pub error: Option<String>,
}

/// Parses Linux `/proc/self/mountinfo` content and returns all FUSE mounts
/// (excluding the `fusectl` control filesystem itself).
#[must_use]
pub fn parse_mountinfo_fuse_connections(content: &str) -> Vec<FuseMountInfo> {
    let mut results = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split_whitespace().collect();
        let post_fields: Vec<&str> = post.split_whitespace().collect();
        if pre_fields.len() < 5 || post_fields.len() < 2 {
            continue;
        }

        let fstype = post_fields[0];
        if fstype == "fusectl"
            || !(fstype == "fuse" || fstype.starts_with("fuse.") || fstype == "fuseblk")
        {
            continue;
        }

        let Ok(kernel_mount_id) = pre_fields[0].parse::<u64>() else {
            continue;
        };
        let Some((_major_str, minor_str)) = pre_fields[2].split_once(':') else {
            continue;
        };
        let Ok(conn_id) = minor_str.parse::<u64>() else {
            continue;
        };
        let mount_point = PathBuf::from(unescape_mountinfo_field(pre_fields[4]));
        let source = unescape_mountinfo_field(post_fields[1]);

        results.push(FuseMountInfo {
            kernel_mount_id,
            conn_id,
            mount_point,
            fstype: fstype.to_string(),
            source,
        });
    }
    results
}

fn unescape_mountinfo_field(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Discovers the topmost FUSE connection ID mounted at `mount_point` by reading
/// `mountinfo_path` (`/proc/self/mountinfo`).
pub fn discover_fuse_conn_id(
    mountinfo_path: &Path,
    mount_point: &Path,
) -> Result<Option<u64>, FuseWatchdogError> {
    let content = match fs::read_to_string(mountinfo_path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(FuseWatchdogError::ReadMountinfo {
                path: mountinfo_path.to_path_buf(),
                source,
            });
        }
    };
    let mounts = parse_mountinfo_fuse_connections(&content);
    let found = mounts
        .into_iter()
        .rev()
        .find(|m| m.mount_point == mount_point)
        .map(|m| m.conn_id);
    Ok(found)
}

#[derive(Default)]
struct WatchdogState {
    mounts: BTreeMap<(String, String), TrackedFuseMount>,
    revoked_conn_ids: BTreeSet<u64>,
}

/// Tracks and aborts guest FUSE mounts so dead host transports never leave
/// guest processes wedged in uninterruptible sleep (`D-state`).
pub struct FuseWatchdog {
    fusectl_root: PathBuf,
    mountinfo_path: PathBuf,
    os_ops: Arc<dyn GuestOsOps>,
    state: Mutex<WatchdogState>,
}

impl FuseWatchdog {
    #[must_use]
    pub fn new(
        fusectl_root: PathBuf,
        mountinfo_path: PathBuf,
        os_ops: Arc<dyn GuestOsOps>,
    ) -> Self {
        Self {
            fusectl_root,
            mountinfo_path,
            os_ops,
            state: Mutex::new(WatchdogState::default()),
        }
    }

    #[must_use]
    pub fn fusectl_root(&self) -> &Path {
        &self.fusectl_root
    }

    /// Registers a FUSE mount for `(session_id, mount_id)`. If `explicit_conn_id`
    /// is `None`, attempts automatic discovery from `mountinfo_path`.
    pub fn register_mount(
        &self,
        session_id: &str,
        mount_id: &str,
        mount_point: PathBuf,
        explicit_conn_id: Option<u64>,
    ) -> Result<TrackedFuseMount, FuseWatchdogError> {
        self.register_mount_in_namespace(
            session_id,
            mount_id,
            mount_point,
            explicit_conn_id,
            None,
            None,
        )
    }

    /// Registers a FUSE mount together with the owning session's mount
    /// namespace PID and/or namespace path for targeted detach on revoke.
    pub fn register_mount_in_namespace(
        &self,
        session_id: &str,
        mount_id: &str,
        mount_point: PathBuf,
        explicit_conn_id: Option<u64>,
        namespace_pid: Option<u32>,
        namespace_path: Option<PathBuf>,
    ) -> Result<TrackedFuseMount, FuseWatchdogError> {
        let resolved_ns_path = match (namespace_path, namespace_pid) {
            (Some(path), _) => Some(path),
            (None, Some(pid)) if pid > 0 => Some(PathBuf::from(format!("/proc/{pid}/ns/mnt"))),
            _ => None,
        };
        let conn_id = match explicit_conn_id {
            Some(id) => Some(id),
            None => self.discover_conn_id_for_namespace(&mount_point, namespace_pid)?,
        };
        let record = TrackedFuseMount {
            session_id: session_id.to_string(),
            mount_id: mount_id.to_string(),
            mount_point,
            conn_id,
            namespace_pid,
            namespace_path: resolved_ns_path,
        };
        let mut st = self.state.lock().expect("fuse watchdog lock");
        if let Some(id) = conn_id {
            st.revoked_conn_ids.remove(&id);
        }
        st.mounts.insert(
            (session_id.to_string(), mount_id.to_string()),
            record.clone(),
        );
        Ok(record)
    }

    fn discover_conn_id_for_namespace(
        &self,
        mount_point: &Path,
        namespace_pid: Option<u32>,
    ) -> Result<Option<u64>, FuseWatchdogError> {
        // When running against real `/proc/self/mountinfo` and a session PID is
        // known, inspect `/proc/<pid>/mountinfo` first since the FUSE mount lives
        // inside that session's private CLONE_NEWNS namespace.
        if self.mountinfo_path == Path::new(PROC_MOUNTINFO_PATH)
            && let Some(pid) = namespace_pid
            && pid > 0
        {
            let ns_mountinfo = PathBuf::from(format!("/proc/{pid}/mountinfo"));
            if let Some(id) = discover_fuse_conn_id(&ns_mountinfo, mount_point)? {
                return Ok(Some(id));
            }
        }
        discover_fuse_conn_id(&self.mountinfo_path, mount_point)
    }

    /// Returns a snapshot of all currently tracked FUSE mounts.
    #[must_use]
    pub fn tracked_mounts(&self) -> Vec<TrackedFuseMount> {
        self.state
            .lock()
            .expect("fuse watchdog lock")
            .mounts
            .values()
            .cloned()
            .collect()
    }

    /// Lists numeric FUSE connection IDs currently exposed under `fusectl_root`.
    pub fn list_active_fusectl_connections(&self) -> Result<Vec<u64>, FuseWatchdogError> {
        let entries = match fs::read_dir(&self.fusectl_root) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(FuseWatchdogError::ScanFusectl {
                    path: self.fusectl_root.clone(),
                    source,
                });
            }
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| FuseWatchdogError::ScanFusectl {
                path: self.fusectl_root.clone(),
                source,
            })?;
            if let Some(name) = entry.file_name().to_str()
                && let Ok(id) = name.parse::<u64>()
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    /// Writes `"1"` to `<fusectl_root>/<conn_id>/abort`.
    ///
    /// Returns `Ok(true)` if the abort control file existed and was written, or
    /// `Ok(false)` if the connection directory no longer exists.
    pub fn abort_connection(&self, conn_id: u64) -> Result<bool, FuseWatchdogError> {
        let conn_dir = self.fusectl_root.join(conn_id.to_string());
        if !conn_dir.exists() {
            return Ok(false);
        }
        let abort_path = conn_dir.join("abort");
        fs::write(&abort_path, b"1").map_err(|source| FuseWatchdogError::AbortWrite {
            conn_id,
            path: abort_path.clone(),
            source,
        })?;
        info!(conn_id, path = %abort_path.display(), "aborted FUSE connection");
        Ok(true)
    }

    /// Revokes a tracked `(session_id, mount_id)` grant.
    ///
    /// When `force_abort_fuse` is `true`, writes `"1"` to the FUSE connection's
    /// `abort` control file BEFORE detaching the mount so unmount never stalls.
    ///
    /// Keeps the tracking entry in place until BOTH abort and detach succeed,
    /// ensuring subsequent retries can complete cleanup if either step fails.
    pub fn revoke_mount(
        &self,
        session_id: &str,
        mount_id: &str,
        force_abort_fuse: bool,
    ) -> Result<RevokeOutcome, FuseWatchdogError> {
        let key = (session_id.to_string(), mount_id.to_string());
        let record = self
            .state
            .lock()
            .expect("fuse watchdog lock")
            .mounts
            .get(&key)
            .cloned();

        let Some(rec) = record else {
            return Ok(RevokeOutcome {
                found: false,
                conn_id: None,
                aborted: false,
                detached: false,
            });
        };

        let conn_id = match rec.conn_id {
            Some(id) => Some(id),
            None => self.discover_conn_id_for_namespace(&rec.mount_point, rec.namespace_pid)?,
        };

        let mut aborted = false;
        if force_abort_fuse && let Some(id) = conn_id {
            // If writing abort fails, `key` stays tracked for retry.
            aborted = self.abort_connection(id)?;
        }

        if let Err(err) = self.os_ops.umount_in_namespace(
            &rec.mount_point,
            true,
            force_abort_fuse,
            rec.namespace_pid,
            rec.namespace_path.as_deref(),
        ) {
            // Preserve tracking entry (with discovered conn_id cached) so retry can finish teardown.
            if let Some(id) = conn_id {
                let mut st = self.state.lock().expect("fuse watchdog lock");
                if let Some(entry) = st.mounts.get_mut(&key) {
                    entry.conn_id = Some(id);
                }
            }
            return Err(FuseWatchdogError::Umount(err));
        }

        // Remove tracking entry ONLY after abort + detach succeeded.
        {
            let mut st = self.state.lock().expect("fuse watchdog lock");
            st.mounts.remove(&key);
            if let Some(id) = conn_id {
                st.revoked_conn_ids.insert(id);
            }
        }

        Ok(RevokeOutcome {
            found: true,
            conn_id,
            aborted,
            detached: true,
        })
    }

    /// Force-aborts and detaches all mounts belonging to `session_id`.
    pub fn abort_session_mounts(
        &self,
        session_id: &str,
    ) -> Vec<(String, Result<RevokeOutcome, FuseWatchdogError>)> {
        let keys: Vec<String> = self
            .state
            .lock()
            .expect("fuse watchdog lock")
            .mounts
            .keys()
            .filter(|(sid, _)| sid == session_id)
            .map(|(_, mid)| mid.clone())
            .collect();

        keys.into_iter()
            .map(|mid| {
                let res = self.revoke_mount(session_id, &mid, true);
                (mid, res)
            })
            .collect()
    }

    /// Emergency disconnect handler: aborts EVERY tracked FUSE connection and
    /// any untracked guest workstation/workspace FUSE mounts visible in
    /// `mountinfo_path`, then detaches them cleanly.
    ///
    /// Retains any mount entry whose abort or detach failed so a subsequent
    /// retry can still clean it up.
    pub fn abort_all_on_disconnect(&self) -> Vec<DisconnectAbortReport> {
        let (tracked, mut aborted_conn_ids) = {
            let st = self.state.lock().expect("fuse watchdog lock");
            let list: Vec<_> = st.mounts.values().cloned().collect();
            let already = st.revoked_conn_ids.clone();
            (list, already)
        };

        let mut reports = Vec::with_capacity(tracked.len());
        let mut succeeded_keys = Vec::new();
        let mut succeeded_conn_ids = Vec::new();

        for rec in tracked {
            let conn_id = match rec.conn_id {
                Some(id) => Some(id),
                None => self
                    .discover_conn_id_for_namespace(&rec.mount_point, rec.namespace_pid)
                    .ok()
                    .flatten(),
            };

            let mut aborted = false;
            let mut error = None;
            if let Some(id) = conn_id {
                match self.abort_connection(id) {
                    Ok(did_abort) => {
                        aborted = did_abort;
                        aborted_conn_ids.insert(id);
                    }
                    Err(err) => {
                        warn!(conn_id = id, error = %err, "failed to abort tracked FUSE conn");
                        error = Some(err.to_string());
                    }
                }
            }

            let detached = match self.os_ops.umount_in_namespace(
                &rec.mount_point,
                true,
                true,
                rec.namespace_pid,
                rec.namespace_path.as_deref(),
            ) {
                Ok(()) => true,
                Err(err) => {
                    if error.is_none() {
                        error = Some(err.to_string());
                    }
                    false
                }
            };

            if detached && error.is_none() {
                succeeded_keys.push((rec.session_id.clone(), rec.mount_id.clone()));
                if let Some(id) = conn_id {
                    succeeded_conn_ids.push(id);
                }
            }

            reports.push(DisconnectAbortReport {
                session_id: rec.session_id,
                mount_id: rec.mount_id,
                mount_point: rec.mount_point,
                conn_id,
                aborted,
                detached,
                error,
            });
        }

        if !succeeded_keys.is_empty() {
            let mut st = self.state.lock().expect("fuse watchdog lock");
            for key in succeeded_keys {
                st.mounts.remove(&key);
            }
            for id in succeeded_conn_ids {
                st.revoked_conn_ids.insert(id);
            }
        }

        // Sweep mountinfo for any orphaned workspace/workstation FUSE mounts
        // whose conn_id was not already aborted above.
        if let Ok(content) = fs::read_to_string(&self.mountinfo_path) {
            for info in parse_mountinfo_fuse_connections(&content) {
                let mp_str = info.mount_point.to_string_lossy();
                let is_guest_mount = mp_str.starts_with(GUEST_WORKSPACE_DIR)
                    || mp_str.starts_with(GUEST_WORKSTATION_MNT_DIR);
                if !is_guest_mount || aborted_conn_ids.contains(&info.conn_id) {
                    continue;
                }
                let mut aborted = false;
                let mut error = None;
                match self.abort_connection(info.conn_id) {
                    Ok(did) => {
                        aborted = did;
                        aborted_conn_ids.insert(info.conn_id);
                    }
                    Err(err) => error = Some(err.to_string()),
                }
                let detached = match self.os_ops.umount(&info.mount_point, true, true) {
                    Ok(()) => true,
                    Err(err) => {
                        if error.is_none() {
                            error = Some(err.to_string());
                        }
                        false
                    }
                };
                reports.push(DisconnectAbortReport {
                    session_id: "<orphaned>".to_string(),
                    mount_id: format!("conn-{}", info.conn_id),
                    mount_point: info.mount_point,
                    conn_id: Some(info.conn_id),
                    aborted,
                    detached,
                    error,
                });
            }
        }

        reports
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::MockGuestOsOps;

    const SAMPLE_MOUNTINFO: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda rw
41 22 0:25 / /sys/fs/fuse/connections rw,nosuid,nodev,noexec shared:12 - fusectl fusectl rw
108 22 0:42 / /workspace rw,nosuid,nodev,relatime shared:40 - fuse.sshfs fs@10.200.0.10:/repo rw,user_id=0,group_id=0
109 22 0:77 / /mnt/workstation/my\\040docs ro,nosuid,nodev shared:41 - fuse.sshfs fs@10.200.0.10:/docs ro
";

    #[test]
    fn parses_mountinfo_fuse_entries_and_excludes_fusectl() {
        let parsed = parse_mountinfo_fuse_connections(SAMPLE_MOUNTINFO);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].conn_id, 42);
        assert_eq!(parsed[0].mount_point, PathBuf::from("/workspace"));
        assert_eq!(parsed[0].fstype, "fuse.sshfs");

        assert_eq!(parsed[1].conn_id, 77);
        assert_eq!(
            parsed[1].mount_point,
            PathBuf::from("/mnt/workstation/my docs")
        );
    }

    #[test]
    fn revokes_mount_by_writing_abort_file_and_detaching() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fusectl_root = tmp.path().join("fusectl");
        let conn42_dir = fusectl_root.join("42");
        fs::create_dir_all(&conn42_dir).expect("mkdir conn42");

        let mountinfo_path = tmp.path().join("mountinfo");
        fs::write(&mountinfo_path, SAMPLE_MOUNTINFO).expect("write mountinfo");

        let mock_ops = Arc::new(MockGuestOsOps::new());
        let watchdog = FuseWatchdog::new(fusectl_root, mountinfo_path, mock_ops.clone());

        let tracked = watchdog
            .register_mount("sess-1", "mnt-ws", PathBuf::from("/workspace"), None)
            .expect("register");
        assert_eq!(tracked.conn_id, Some(42));

        let outcome = watchdog
            .revoke_mount("sess-1", "mnt-ws", true)
            .expect("revoke");
        assert_eq!(
            outcome,
            RevokeOutcome {
                found: true,
                conn_id: Some(42),
                aborted: true,
                detached: true,
            }
        );

        let abort_data = fs::read_to_string(conn42_dir.join("abort")).expect("read abort");
        assert_eq!(abort_data, "1");
        assert_eq!(
            mock_ops.umount_calls(),
            vec![(PathBuf::from("/workspace"), true, true)]
        );
    }

    #[test]
    fn aborts_all_active_fuse_connections_on_host_disconnect() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fusectl_root = tmp.path().join("fusectl");
        let conn42 = fusectl_root.join("42");
        let conn77 = fusectl_root.join("77");
        fs::create_dir_all(&conn42).expect("mkdir 42");
        fs::create_dir_all(&conn77).expect("mkdir 77");

        let mountinfo_path = tmp.path().join("mountinfo");
        fs::write(&mountinfo_path, SAMPLE_MOUNTINFO).expect("write mountinfo");

        let mock_ops = Arc::new(MockGuestOsOps::new());
        let watchdog = FuseWatchdog::new(fusectl_root, mountinfo_path, mock_ops.clone());

        watchdog
            .register_mount("sess-a", "m1", PathBuf::from("/workspace"), None)
            .expect("reg a");
        watchdog
            .register_mount(
                "sess-b",
                "m2",
                PathBuf::from("/mnt/workstation/my docs"),
                None,
            )
            .expect("reg b");

        let ids = watchdog
            .list_active_fusectl_connections()
            .expect("list fusectl");
        assert_eq!(ids, vec![42, 77]);

        let reports = watchdog.abort_all_on_disconnect();
        assert_eq!(reports.len(), 2);
        assert!(
            reports
                .iter()
                .all(|r| r.aborted && r.detached && r.error.is_none())
        );

        assert_eq!(fs::read_to_string(conn42.join("abort")).expect("42"), "1");
        assert_eq!(fs::read_to_string(conn77.join("abort")).expect("77"), "1");
        assert_eq!(mock_ops.umount_calls().len(), 2);
        assert!(watchdog.tracked_mounts().is_empty());
    }

    #[test]
    fn revoke_mount_retains_entry_on_failure_and_targets_owning_namespace_on_retry() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fusectl_root = tmp.path().join("fusectl");
        let conn42_dir = fusectl_root.join("42");
        fs::create_dir_all(&conn42_dir).expect("mkdir 42");

        let mountinfo_path = tmp.path().join("mountinfo");
        fs::write(&mountinfo_path, SAMPLE_MOUNTINFO).expect("write mountinfo");

        let mock_ops = Arc::new(MockGuestOsOps::new());
        mock_ops.fail_umount_at(PathBuf::from("/workspace"));

        let watchdog = FuseWatchdog::new(fusectl_root, mountinfo_path, mock_ops.clone());
        let ns_path = PathBuf::from("/proc/4321/ns/mnt");
        let tracked = watchdog
            .register_mount_in_namespace(
                "sess-retry",
                "mnt-ws",
                PathBuf::from("/workspace"),
                None,
                Some(4321),
                Some(ns_path.clone()),
            )
            .expect("register");
        assert_eq!(tracked.conn_id, Some(42));
        assert_eq!(tracked.namespace_pid, Some(4321));
        assert_eq!(tracked.namespace_path, Some(ns_path.clone()));

        // First revoke fails on umount -> entry MUST remain tracked for retry!
        let err = watchdog
            .revoke_mount("sess-retry", "mnt-ws", true)
            .expect_err("umount failure must propagate");
        assert!(matches!(err, FuseWatchdogError::Umount(_)));
        assert_eq!(
            watchdog.tracked_mounts().len(),
            1,
            "failed revoke MUST NOT drop the mount tracking entry"
        );

        // Clear injected failure and retry -> succeeds with targeted namespace detach and clears entry!
        mock_ops.clear_fail_umount_at(Path::new("/workspace"));
        let outcome = watchdog
            .revoke_mount("sess-retry", "mnt-ws", true)
            .expect("retry revoke succeeds");
        assert_eq!(
            outcome,
            RevokeOutcome {
                found: true,
                conn_id: Some(42),
                aborted: true,
                detached: true,
            }
        );
        assert!(watchdog.tracked_mounts().is_empty());
        assert_eq!(
            mock_ops.umount_namespace_calls(),
            vec![(
                PathBuf::from("/workspace"),
                true,
                true,
                Some(4321),
                Some(ns_path),
            )]
        );
    }
}
