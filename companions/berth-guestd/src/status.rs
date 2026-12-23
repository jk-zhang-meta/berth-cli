//! Zero-env atomic status publisher for `/run/sys-state/quota.json`,
//! `/run/sys-state/workstation.json`, and `/run/sys-state/workstation-prompt.txt`.
//!
//! Each session owns its own [`StatusPublisher`] pointing at that session's
//! private `sys-state` directory (bound to `/run/sys-state` inside the
//! session's mount namespace). Files are written atomically (temp file in the
//! same root-owned `0755` directory -> `chmod 0444` -> `rename`), ensuring
//! readers never see partial JSON and unprivileged users cannot tamper with
//! status files or observe sibling sessions.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Neutral filenames inside `/run/sys-state/`.
pub const QUOTA_FILENAME: &str = "quota.json";
pub const WORKSTATION_FILENAME: &str = "workstation.json";
pub const WORKSTATION_PROMPT_FILENAME: &str = "workstation-prompt.txt";

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors returned by [`StatusPublisher`] and [`StatusRegistry`].
#[derive(Debug, Error)]
pub enum StatusError {
    #[error("stale lease generation: received {received}, current is {current}")]
    StaleLeaseGeneration { received: u64, current: u64 },

    #[error(
        "out-of-order status sequence for lease {lease_generation}: received {received}, last accepted {last_accepted}"
    )]
    OutOfOrderSequence {
        lease_generation: u64,
        received: u64,
        last_accepted: u64,
    },

    #[error("unknown session for status update: {0}")]
    UnknownSession(String),

    #[error("failed to publish status file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to serialize status JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Incoming status snapshot fields extracted from `ControlMessage::StatusSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshotInput {
    pub schema_version: u32,
    pub session_id: String,
    pub lease_generation: u64,
    pub sequence: u64,
    pub updated_at_unix: i64,
    pub expires_at_unix: Option<i64>,
    pub stale: bool,
    pub account_label: String,
    pub workspace_label: String,
    pub platform: String,
    pub account_type: String,
    pub auth_mode: String,
    pub payload_json: serde_json::Value,
}

/// Guest-visible neutral JSON schema written atomically to `/run/sys-state/quota.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedStatusRecord {
    pub schema_version: u32,
    pub lease_generation: u64,
    pub sequence: u64,
    pub updated_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
    pub account_label: String,
    pub workspace_label: String,
    pub platform: String,
    pub account_type: String,
    pub auth_mode: String,
    pub payload: serde_json::Value,
}

/// Per-session atomic status publisher.
#[derive(Debug)]
pub struct StatusPublisher {
    sys_state_dir: PathBuf,
    last_lease_generation: Option<u64>,
    last_sequence: u64,
    current: Option<PublishedStatusRecord>,
}

impl StatusPublisher {
    /// Creates a publisher targeting `<sys_state_dir>/quota.json`.
    pub fn new(sys_state_dir: PathBuf) -> Result<Self, StatusError> {
        ensure_sys_state_dir(&sys_state_dir)?;
        Ok(Self {
            sys_state_dir,
            last_lease_generation: None,
            last_sequence: 0,
            current: None,
        })
    }

    /// Returns the host-side backing path to this session's `quota.json`.
    #[must_use]
    pub fn quota_path(&self) -> PathBuf {
        self.sys_state_dir.join(QUOTA_FILENAME)
    }

    /// Returns the last published status record, if any.
    #[must_use]
    pub fn current(&self) -> Option<&PublishedStatusRecord> {
        self.current.as_ref()
    }

    /// Validates sequence ordering per `lease_generation` and atomically publishes
    /// `quota.json` with `0444` permissions.
    pub fn apply_snapshot(
        &mut self,
        input: StatusSnapshotInput,
        now_unix: i64,
    ) -> Result<PublishedStatusRecord, StatusError> {
        if let Some(prev_gen) = self.last_lease_generation {
            if input.lease_generation < prev_gen {
                return Err(StatusError::StaleLeaseGeneration {
                    received: input.lease_generation,
                    current: prev_gen,
                });
            }
            if input.lease_generation == prev_gen && input.sequence <= self.last_sequence {
                return Err(StatusError::OutOfOrderSequence {
                    lease_generation: prev_gen,
                    received: input.sequence,
                    last_accepted: self.last_sequence,
                });
            }
        }

        let expired = input.expires_at_unix.is_some_and(|exp| now_unix >= exp);
        let stale = input.stale || expired;
        let stale_reason = if expired {
            Some("expired".to_string())
        } else if input.stale {
            Some("upstream_stale".to_string())
        } else {
            None
        };

        let record = PublishedStatusRecord {
            schema_version: input.schema_version,
            lease_generation: input.lease_generation,
            sequence: input.sequence,
            updated_at_unix: input.updated_at_unix,
            expires_at_unix: input.expires_at_unix,
            stale,
            stale_reason,
            account_label: input.account_label,
            workspace_label: input.workspace_label,
            platform: input.platform,
            account_type: input.account_type,
            auth_mode: input.auth_mode,
            payload: input.payload_json,
        };

        let bytes = serde_json::to_vec(&record)?;
        atomic_write_readonly(&self.sys_state_dir, QUOTA_FILENAME, &bytes, 0o444)?;

        self.last_lease_generation = Some(input.lease_generation);
        self.last_sequence = input.sequence;
        self.current = Some(record.clone());
        Ok(record)
    }

    /// Marks the session's `quota.json` as `stale: true` atomically.
    pub fn mark_stale(
        &mut self,
        reason: &str,
        now_unix: i64,
    ) -> Result<PublishedStatusRecord, StatusError> {
        let mut record = match self.current.clone() {
            Some(existing) => existing,
            None => PublishedStatusRecord {
                schema_version: 1,
                lease_generation: 0,
                sequence: 0,
                updated_at_unix: now_unix,
                expires_at_unix: None,
                stale: true,
                stale_reason: Some(reason.to_string()),
                account_label: String::new(),
                workspace_label: String::new(),
                platform: String::new(),
                account_type: String::new(),
                auth_mode: String::new(),
                payload: serde_json::Value::Null,
            },
        };

        record.stale = true;
        record.stale_reason = Some(reason.to_string());

        let bytes = serde_json::to_vec(&record)?;
        atomic_write_readonly(&self.sys_state_dir, QUOTA_FILENAME, &bytes, 0o444)?;
        self.current = Some(record.clone());
        Ok(record)
    }

    /// Checks whether the current snapshot has reached `expires_at_unix` and
    /// atomically marks it stale if so. Returns `Ok(true)` if transitioned.
    pub fn check_expiry(&mut self, now_unix: i64) -> Result<bool, StatusError> {
        let should_expire = self.current.as_ref().is_some_and(|rec| {
            !rec.stale && rec.expires_at_unix.is_some_and(|exp| now_unix >= exp)
        });
        if should_expire {
            self.mark_stale("expired", now_unix)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Thread-safe registry mapping `session_id` -> [`StatusPublisher`].
#[derive(Default)]
pub struct StatusRegistry {
    publishers: Mutex<BTreeMap<String, StatusPublisher>>,
}

impl StatusRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_session(
        &self,
        session_id: &str,
        sys_state_dir: PathBuf,
    ) -> Result<(), StatusError> {
        let publisher = StatusPublisher::new(sys_state_dir)?;
        self.publishers
            .lock()
            .expect("status registry lock")
            .insert(session_id.to_string(), publisher);
        Ok(())
    }

    pub fn unregister_session(&self, session_id: &str) {
        self.publishers
            .lock()
            .expect("status registry lock")
            .remove(session_id);
    }

    pub fn apply_snapshot(
        &self,
        input: StatusSnapshotInput,
        now_unix: i64,
    ) -> Result<PublishedStatusRecord, StatusError> {
        let mut map = self.publishers.lock().expect("status registry lock");
        let publisher = map
            .get_mut(&input.session_id)
            .ok_or_else(|| StatusError::UnknownSession(input.session_id.clone()))?;
        publisher.apply_snapshot(input, now_unix)
    }

    /// Marks every registered session's `quota.json` stale on host disconnect.
    pub fn mark_all_stale_on_disconnect(
        &self,
        now_unix: i64,
    ) -> Vec<(String, Result<(), StatusError>)> {
        let mut map = self.publishers.lock().expect("status registry lock");
        map.iter_mut()
            .map(|(sid, pub_ref)| {
                let res = pub_ref
                    .mark_stale("host_disconnected", now_unix)
                    .map(|_| ());
                (sid.clone(), res)
            })
            .collect()
    }

    /// Checks expiry across all sessions and returns the IDs marked stale.
    pub fn sweep_expired(&self, now_unix: i64) -> Result<Vec<String>, StatusError> {
        let mut map = self.publishers.lock().expect("status registry lock");
        let mut expired_sessions = Vec::new();
        for (sid, pub_ref) in map.iter_mut() {
            if pub_ref.check_expiry(now_unix)? {
                expired_sessions.push(sid.clone());
            }
        }
        Ok(expired_sessions)
    }
}

/// Atomically publishes `/run/sys-state/workstation.json` (`0444`).
pub fn publish_workstation_metadata(
    sys_state_dir: &Path,
    metadata: &serde_json::Value,
) -> Result<PathBuf, StatusError> {
    ensure_sys_state_dir(sys_state_dir)?;
    let bytes = serde_json::to_vec(metadata)?;
    atomic_write_readonly(sys_state_dir, WORKSTATION_FILENAME, &bytes, 0o444)
}

/// Atomically publishes `/run/sys-state/workstation-prompt.txt` (`0444`).
pub fn publish_workstation_prompt(
    sys_state_dir: &Path,
    prompt_content: &str,
) -> Result<PathBuf, StatusError> {
    ensure_sys_state_dir(sys_state_dir)?;
    atomic_write_readonly(
        sys_state_dir,
        WORKSTATION_PROMPT_FILENAME,
        prompt_content.as_bytes(),
        0o444,
    )
}

/// Atomically writes `data` into `dir/filename` by writing a unique hidden temp
/// file in `dir`, setting its POSIX mode to `mode`, syncing, and renaming.
pub fn atomic_write_readonly(
    dir: &Path,
    filename: &str,
    data: &[u8],
    mode: u32,
) -> Result<PathBuf, StatusError> {
    let target = dir.join(filename);
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{filename}.tmp.{}.{seq}", std::process::id());
    let tmp_path = dir.join(tmp_name);

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;

        fs::rename(&tmp_path, &target)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StatusError::Io {
            path: target,
            source,
        });
    }

    Ok(target)
}

fn ensure_sys_state_dir(dir: &Path) -> Result<(), StatusError> {
    fs::create_dir_all(dir).map_err(|source| StatusError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(|source| {
            StatusError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

/// Returns current UNIX epoch seconds.
#[must_use]
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_snapshot(
        session_id: &str,
        lease_generation: u64,
        sequence: u64,
        expires_at_unix: Option<i64>,
    ) -> StatusSnapshotInput {
        StatusSnapshotInput {
            schema_version: 2,
            session_id: session_id.to_string(),
            lease_generation,
            sequence,
            updated_at_unix: 1_760_000_000,
            expires_at_unix,
            stale: false,
            account_label: "acct-a".to_string(),
            workspace_label: "repo-a".to_string(),
            platform: "linux".to_string(),
            account_type: "oauth".to_string(),
            auth_mode: "gateway".to_string(),
            payload_json: json!({"remaining_pct": 82}),
        }
    }

    #[test]
    fn rejects_out_of_order_sequence_and_stale_lease_generation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut publisher = StatusPublisher::new(tmp.path().join("sys-state")).expect("publisher");

        let r1 = publisher
            .apply_snapshot(
                sample_snapshot("s1", 2, 10, Some(1_760_001_000)),
                1_760_000_100,
            )
            .expect("first snapshot");
        assert_eq!(r1.sequence, 10);
        assert!(!r1.stale);

        // Duplicate sequence in same lease generation is rejected.
        let dup = publisher.apply_snapshot(
            sample_snapshot("s1", 2, 10, Some(1_760_001_000)),
            1_760_000_101,
        );
        assert!(matches!(dup, Err(StatusError::OutOfOrderSequence { .. })));

        // Lower sequence in same lease generation is rejected.
        let lower = publisher.apply_snapshot(
            sample_snapshot("s1", 2, 9, Some(1_760_001_000)),
            1_760_000_102,
        );
        assert!(matches!(lower, Err(StatusError::OutOfOrderSequence { .. })));

        // Lower lease generation is rejected.
        let old_lease = publisher.apply_snapshot(
            sample_snapshot("s1", 1, 999, Some(1_760_001_000)),
            1_760_000_103,
        );
        assert!(matches!(
            old_lease,
            Err(StatusError::StaleLeaseGeneration {
                received: 1,
                current: 2
            })
        ));

        // Higher sequence in same lease generation succeeds.
        let r2 = publisher
            .apply_snapshot(
                sample_snapshot("s1", 2, 11, Some(1_760_001_000)),
                1_760_000_104,
            )
            .expect("next sequence");
        assert_eq!(r2.sequence, 11);

        // Newer lease generation resets sequence counter cleanly.
        let r3 = publisher
            .apply_snapshot(
                sample_snapshot("s1", 3, 1, Some(1_760_002_000)),
                1_760_000_105,
            )
            .expect("new lease");
        assert_eq!(r3.lease_generation, 3);
        assert_eq!(r3.sequence, 1);

        // Verify on-disk file is readable JSON with mode 0444 and no leftover temp files.
        let raw = fs::read_to_string(publisher.quota_path()).expect("read quota.json");
        let parsed: PublishedStatusRecord = serde_json::from_str(&raw).expect("parse quota.json");
        assert_eq!(parsed.lease_generation, 3);
        assert_eq!(parsed.sequence, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(publisher.quota_path())
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o444);
        }

        let entries: Vec<_> = fs::read_dir(tmp.path().join("sys-state"))
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn marks_stale_on_expiry_and_host_disconnect() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let reg = StatusRegistry::new();
        let s1_dir = tmp.path().join("s1/sys-state");
        let s2_dir = tmp.path().join("s2/sys-state");
        reg.register_session("s1", s1_dir.clone()).expect("reg s1");
        reg.register_session("s2", s2_dir.clone()).expect("reg s2");

        reg.apply_snapshot(
            sample_snapshot("s1", 1, 1, Some(1_760_000_500)),
            1_760_000_100,
        )
        .expect("s1 snap");
        reg.apply_snapshot(sample_snapshot("s2", 1, 1, None), 1_760_000_100)
            .expect("s2 snap");

        // Expiry marks s1 stale while leaving s2 fresh.
        let expired = reg.sweep_expired(1_760_000_600).expect("sweep");
        assert_eq!(expired, vec!["s1".to_string()]);

        let s1_disk: PublishedStatusRecord =
            serde_json::from_str(&fs::read_to_string(s1_dir.join(QUOTA_FILENAME)).expect("s1"))
                .expect("parse s1");
        let s2_disk: PublishedStatusRecord =
            serde_json::from_str(&fs::read_to_string(s2_dir.join(QUOTA_FILENAME)).expect("s2"))
                .expect("parse s2");
        assert!(s1_disk.stale);
        assert_eq!(s1_disk.stale_reason.as_deref(), Some("expired"));
        assert!(!s2_disk.stale);

        // Host disconnect marks all active sessions stale atomically.
        let results = reg.mark_all_stale_on_disconnect(1_760_000_700);
        assert_eq!(results.len(), 2);
        for (_, r) in results {
            assert!(r.is_ok());
        }

        let s2_after: PublishedStatusRecord =
            serde_json::from_str(&fs::read_to_string(s2_dir.join(QUOTA_FILENAME)).expect("s2"))
                .expect("parse s2 after");
        assert!(s2_after.stale);
        assert_eq!(s2_after.stale_reason.as_deref(), Some("host_disconnected"));

        // Reconnect with a newer lease generation clears stale cleanly.
        let recovered = reg
            .apply_snapshot(sample_snapshot("s2", 2, 1, None), 1_760_000_800)
            .expect("recover s2");
        assert!(!recovered.stale);
        assert_eq!(recovered.stale_reason, None);
        assert_eq!(recovered.lease_generation, 2);
    }
}
