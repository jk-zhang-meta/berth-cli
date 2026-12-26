//! Host-side one-way `SessionMirror` replica receiver and safe host session importer.
//!
//! Architecture invariants:
//! - Guest `home.img` is the single authoritative store; host
//!   `<state_dir>/cages/<acct>/sessions-mirror/<provider>/<rel_path>` is a
//!   read-oriented one-way replica.
//! - JSONL streams (`MirrorArtifactKind::JsonlRecord` / `SyncArtifactKind::Transcript`):
//!   monotonic offset enforcement, SHA-256 verification on every chunk, and
//!   clean truncation handling (`offset == 0` with newer generation).
//! - SQLite online backups (`MirrorArtifactKind::SqliteBackupChunk` /
//!   `SyncArtifactKind::Database`): stages chunks into a private temporary file,
//!   verifies SHA-256 on every chunk + expected total length, and commits via
//!   atomic rename on `eof == true` — NEVER touching live `-wal` or `-shm` files!
//! - [`import_host_session_safe`]: explicitly rewrites ONLY structured JSON keys
//!   declared in [`SessionStoreSpec::path_rewrite_json_keys`] (`host_workspace -> /workspace`)
//!   into a separate destination file while leaving the original host file 100% untouched!

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

use berth_protocol::{ControlMessage, SyncArtifactKind};

use crate::agent_adapter::SessionStoreSpec;
use crate::vm::backend::{VmError, sha256_bytes_hex, sha256_file_hex, validate_safe_id};

/// Domain classification for one-way guest->host session mirror chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MirrorArtifactKind {
    JsonlRecord,
    SqliteBackupChunk,
    Metadata,
    Attachment,
    Tombstone,
}

impl From<SyncArtifactKind> for MirrorArtifactKind {
    fn from(value: SyncArtifactKind) -> Self {
        match value {
            SyncArtifactKind::Transcript => Self::JsonlRecord,
            SyncArtifactKind::Database => Self::SqliteBackupChunk,
            SyncArtifactKind::Metadata => Self::Metadata,
            SyncArtifactKind::Attachment => Self::Attachment,
            SyncArtifactKind::Tombstone => Self::Tombstone,
        }
    }
}

impl From<MirrorArtifactKind> for SyncArtifactKind {
    fn from(value: MirrorArtifactKind) -> Self {
        match value {
            MirrorArtifactKind::JsonlRecord => Self::Transcript,
            MirrorArtifactKind::SqliteBackupChunk => Self::Database,
            MirrorArtifactKind::Metadata => Self::Metadata,
            MirrorArtifactKind::Attachment => Self::Attachment,
            MirrorArtifactKind::Tombstone => Self::Tombstone,
        }
    }
}

/// Typed chunk envelope accepted by [`SessionMirror::apply_chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorChunk {
    pub account_key: String,
    pub provider: String,
    pub kind: MirrorArtifactKind,
    pub rel_path: String,
    pub generation: u64,
    pub offset: u64,
    pub total_bytes: Option<u64>,
    pub sha256_hex: String,
    pub data_b64: String,
    pub eof: bool,
}

impl MirrorChunk {
    /// Constructs a verified [`MirrorChunk`] directly from raw chunk bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_bytes(
        account_key: impl Into<String>,
        provider: impl Into<String>,
        kind: MirrorArtifactKind,
        rel_path: impl Into<String>,
        generation: u64,
        offset: u64,
        total_bytes: Option<u64>,
        raw_bytes: &[u8],
        eof: bool,
    ) -> Self {
        Self {
            account_key: account_key.into(),
            provider: provider.into(),
            kind,
            rel_path: rel_path.into(),
            generation,
            offset,
            total_bytes,
            sha256_hex: sha256_bytes_hex(raw_bytes),
            data_b64: BASE64.encode(raw_bytes),
            eof,
        }
    }

    /// Converts a wire [`ControlMessage::SessionSyncChunk`] into a [`MirrorChunk`].
    pub fn from_control_message(msg: &ControlMessage) -> Result<Self, VmError> {
        match msg {
            ControlMessage::SessionSyncChunk {
                account_key,
                provider,
                kind,
                rel_path,
                generation,
                offset,
                total_bytes,
                sha256_hex,
                data_b64,
                eof,
            } => Ok(Self {
                account_key: account_key.clone(),
                provider: provider.clone(),
                kind: (*kind).into(),
                rel_path: rel_path.clone(),
                generation: *generation,
                offset: *offset,
                total_bytes: *total_bytes,
                sha256_hex: sha256_hex.clone(),
                data_b64: data_b64.clone(),
                eof: *eof,
            }),
            other => Err(VmError::SessionSync(format!(
                "expected SessionSyncChunk control message, got {other:?}"
            ))),
        }
    }
}

/// Durable acknowledgment emitted after applying a [`MirrorChunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorAck {
    pub generation: u64,
    pub offset: u64,
    pub durable: bool,
    pub target_path: PathBuf,
}

impl MirrorAck {
    pub fn to_control_message(&self) -> ControlMessage {
        ControlMessage::SessionSyncAck {
            generation: self.generation,
            offset: self.offset,
            durable: self.durable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JsonlCursor {
    generation: u64,
    offset: u64,
}

#[derive(Debug, Clone)]
struct StagedUpload {
    generation: u64,
    temp_path: PathBuf,
    written_bytes: u64,
    expected_total_bytes: Option<u64>,
}

/// Host-side one-way session replica receiver rooted at
/// `<state_dir>/cages/<account_key>/sessions-mirror/`.
#[derive(Debug)]
pub struct SessionMirror {
    state_dir: PathBuf,
    account_key: String,
    jsonl_cursors: HashMap<PathBuf, JsonlCursor>,
    staged_uploads: HashMap<PathBuf, StagedUpload>,
}

impl Drop for SessionMirror {
    fn drop(&mut self) {
        for (_, stage) in self.staged_uploads.drain() {
            let _ = fs::remove_file(&stage.temp_path);
        }
    }
}

impl SessionMirror {
    /// Opens a mirror receiver scoped strictly to one `account_key`.
    pub fn new(
        state_dir: impl Into<PathBuf>,
        account_key: impl Into<String>,
    ) -> Result<Self, VmError> {
        let account_key = account_key.into();
        validate_safe_id(&account_key, "account_key")?;
        Ok(Self {
            state_dir: state_dir.into(),
            account_key,
            jsonl_cursors: HashMap::new(),
            staged_uploads: HashMap::new(),
        })
    }

    /// Returns `<state_dir>/cages/<account_key>/sessions-mirror`.
    pub fn mirror_root(&self) -> PathBuf {
        self.state_dir
            .join("cages")
            .join(&self.account_key)
            .join("sessions-mirror")
    }

    /// Returns the highest persisted JSONL cursor generation recorded under
    /// `<mirror_root>/.cursors/<provider>/` (or `0` when none exist yet).
    ///
    /// Host mirror callers add this offset to ephemeral guest-side generations
    /// after a cold Micro-VM restart so monotonic generation enforcement stays
    /// intact across VM lifecycles.
    pub fn max_persisted_generation(&self, provider: &str) -> u64 {
        if validate_safe_id(provider, "provider").is_err() {
            return 0;
        }
        let cursor_root = self.mirror_root().join(".cursors").join(provider);
        if !cursor_root.is_dir() {
            return 0;
        }
        let mut max_gen = 0u64;
        for entry in walkdir::WalkDir::new(&cursor_root)
            .follow_links(false)
            .max_depth(10)
            .into_iter()
            .flatten()
        {
            if entry.path_is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_none_or(|n| !n.ends_with(".cursor.json"))
            {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(path)
                && let Ok(parsed) = serde_json::from_str::<JsonlCursor>(&raw)
            {
                max_gen = max_gen.max(parsed.generation);
            }
        }
        max_gen
    }

    /// Convenience entrypoint accepting a wire [`ControlMessage::SessionSyncChunk`].
    pub fn apply_control_chunk(&mut self, msg: &ControlMessage) -> Result<MirrorAck, VmError> {
        let chunk = MirrorChunk::from_control_message(msg)?;
        self.apply_chunk(&chunk)
    }

    /// Validates and applies a single one-way replica [`MirrorChunk`].
    pub fn apply_chunk(&mut self, chunk: &MirrorChunk) -> Result<MirrorAck, VmError> {
        if chunk.account_key != self.account_key {
            return Err(VmError::SessionSync(format!(
                "chunk account_key '{}' does not match mirror account_key '{}'",
                chunk.account_key, self.account_key
            )));
        }
        validate_safe_id(&chunk.provider, "provider")?;
        let rel = normalize_mirror_relpath(&chunk.rel_path)?;
        let target_path = self.mirror_root().join(&chunk.provider).join(&rel);
        let cursor_meta_path = self.jsonl_cursor_meta_path(&chunk.provider, &rel);

        if chunk.kind == MirrorArtifactKind::Tombstone {
            if let Some(prev) = self.staged_uploads.remove(&target_path) {
                let _ = fs::remove_file(&prev.temp_path);
            }
            self.jsonl_cursors.remove(&target_path);
            if target_path.exists() {
                fs::remove_file(&target_path)?;
            }
            if cursor_meta_path.exists() {
                let _ = fs::remove_file(&cursor_meta_path);
            }
            return Ok(MirrorAck {
                generation: chunk.generation,
                offset: 0,
                durable: true,
                target_path,
            });
        }

        let raw = BASE64
            .decode(chunk.data_b64.as_bytes())
            .map_err(|e| VmError::SessionSync(format!("invalid chunk base64: {e}")))?;
        let actual_sha = sha256_bytes_hex(&raw);
        if actual_sha != chunk.sha256_hex {
            return Err(VmError::VerificationFailed(format!(
                "session sync chunk SHA-256 mismatch for '{}': expected {}, got {actual_sha}",
                chunk.rel_path, chunk.sha256_hex
            )));
        }

        match chunk.kind {
            MirrorArtifactKind::JsonlRecord => {
                self.apply_jsonl_chunk(&target_path, &cursor_meta_path, chunk, &raw)
            }
            MirrorArtifactKind::SqliteBackupChunk => {
                self.apply_staged_atomic_chunk(&target_path, chunk, &raw, true)
            }
            MirrorArtifactKind::Metadata | MirrorArtifactKind::Attachment => {
                self.apply_staged_atomic_chunk(&target_path, chunk, &raw, false)
            }
            MirrorArtifactKind::Tombstone => unreachable!("handled above"),
        }
    }

    fn jsonl_cursor_meta_path(&self, provider: &str, rel: &Path) -> PathBuf {
        let mut meta_rel = rel.as_os_str().to_os_string();
        meta_rel.push(".cursor.json");
        self.mirror_root()
            .join(".cursors")
            .join(provider)
            .join(meta_rel)
    }

    fn load_persisted_jsonl_cursor(
        &self,
        target_path: &Path,
        cursor_meta_path: &Path,
    ) -> Result<Option<JsonlCursor>, VmError> {
        let meta = match fs::metadata(target_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let file_len = meta.len();

        match fs::read_to_string(cursor_meta_path) {
            Ok(raw) => {
                let parsed: JsonlCursor = serde_json::from_str(&raw).map_err(|e| {
                    VmError::SessionSync(format!(
                        "corrupt persisted JSONL cursor metadata {}: {e}",
                        cursor_meta_path.display()
                    ))
                })?;
                Ok(Some(JsonlCursor {
                    generation: parsed.generation,
                    offset: file_len,
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Some(JsonlCursor {
                generation: 0,
                offset: file_len,
            })),
            Err(e) => Err(e.into()),
        }
    }

    fn persist_jsonl_cursor(cursor_meta_path: &Path, cursor: &JsonlCursor) -> Result<(), VmError> {
        if let Some(parent) = cursor_meta_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_vec(cursor)
            .map_err(|e| VmError::SessionSync(format!("serialize JSONL cursor metadata: {e}")))?;
        let tmp_path = sibling_temp_path(cursor_meta_path, "cursor");
        let write_res = (|| -> Result<(), VmError> {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, cursor_meta_path)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    fn apply_jsonl_chunk(
        &mut self,
        target_path: &Path,
        cursor_meta_path: &Path,
        chunk: &MirrorChunk,
        raw: &[u8],
    ) -> Result<MirrorAck, VmError> {
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // If a multi-chunk atomic replacement of an existing transcript is in
        // flight, keep appending into its staged temp file until `eof == true`
        // so an interrupted cold-restart mirror NEVER truncates the existing
        // complete host transcript.
        if let Some(stage) = self.staged_uploads.get_mut(target_path) {
            if chunk.offset == 0 && chunk.generation > stage.generation {
                // Newer replacement generation supersedes the abandoned staged upload.
                if let Some(old) = self.staged_uploads.remove(target_path) {
                    let _ = fs::remove_file(&old.temp_path);
                }
            } else {
                if chunk.generation != stage.generation || chunk.offset != stage.written_bytes {
                    return Err(VmError::SessionSync(format!(
                        "non-monotonic staged JSONL replacement for '{}': got (gen={}, offset={}), expected (gen={}, offset={})",
                        chunk.rel_path,
                        chunk.generation,
                        chunk.offset,
                        stage.generation,
                        stage.written_bytes
                    )));
                }
                let next_written = stage.written_bytes + raw.len() as u64;
                if let Some(expected_total) = stage.expected_total_bytes.or(chunk.total_bytes)
                    && next_written > expected_total
                {
                    let bad = self.staged_uploads.remove(target_path).unwrap();
                    let _ = fs::remove_file(&bad.temp_path);
                    return Err(VmError::VerificationFailed(format!(
                        "staged JSONL replacement exceeded total_bytes for '{}': expected {expected_total}, got {next_written}",
                        chunk.rel_path
                    )));
                }
                let mut f = OpenOptions::new().append(true).open(&stage.temp_path)?;
                f.write_all(raw)?;
                f.sync_all()?;
                stage.written_bytes = next_written;

                if chunk.eof {
                    let stage = self.staged_uploads.remove(target_path).unwrap();
                    if let Some(expected_total) = stage.expected_total_bytes.or(chunk.total_bytes)
                        && stage.written_bytes != expected_total
                    {
                        let _ = fs::remove_file(&stage.temp_path);
                        return Err(VmError::VerificationFailed(format!(
                            "staged JSONL replacement size mismatch for '{}': expected {expected_total}, got {}",
                            chunk.rel_path, stage.written_bytes
                        )));
                    }
                    fs::rename(&stage.temp_path, target_path)?;
                    let next_cursor = JsonlCursor {
                        generation: chunk.generation,
                        offset: stage.written_bytes,
                    };
                    Self::persist_jsonl_cursor(cursor_meta_path, &next_cursor)?;
                    self.jsonl_cursors
                        .insert(target_path.to_path_buf(), next_cursor);
                    return Ok(MirrorAck {
                        generation: chunk.generation,
                        offset: stage.written_bytes,
                        durable: true,
                        target_path: target_path.to_path_buf(),
                    });
                }

                return Ok(MirrorAck {
                    generation: chunk.generation,
                    offset: stage.written_bytes,
                    durable: false,
                    target_path: target_path.to_path_buf(),
                });
            }
        }

        let existing_cursor = match self.jsonl_cursors.get(target_path).cloned() {
            Some(cur) => Some(cur),
            None => self.load_persisted_jsonl_cursor(target_path, cursor_meta_path)?,
        };

        let is_truncation_reset = match existing_cursor {
            None => {
                if chunk.offset != 0 {
                    return Err(VmError::SessionSync(format!(
                        "initial JSONL chunk for new file '{}' must start at offset 0, got offset {}",
                        chunk.rel_path, chunk.offset
                    )));
                }
                true
            }
            Some(ref cur) => {
                if chunk.offset == 0 && (chunk.generation > cur.generation || cur.offset == 0) {
                    true
                } else if chunk.offset == cur.offset && chunk.generation >= cur.generation {
                    false
                } else {
                    return Err(VmError::SessionSync(format!(
                        "non-monotonic JSONL offset for '{}': got (gen={}, offset={}), expected offset={} (gen>={}) or truncation reset at offset=0 with higher generation",
                        chunk.rel_path, chunk.generation, chunk.offset, cur.offset, cur.generation
                    )));
                }
            }
        };

        // Multi-chunk replacement of an already-populated host transcript MUST
        // stage privately until `eof == true` so interruption preserves the old file!
        if is_truncation_reset
            && !chunk.eof
            && existing_cursor.as_ref().is_some_and(|c| c.offset > 0)
        {
            if let Some(expected_total) = chunk.total_bytes
                && (raw.len() as u64) > expected_total
            {
                return Err(VmError::VerificationFailed(format!(
                    "staged JSONL replacement exceeded total_bytes for '{}': expected <= {expected_total}, got {}",
                    chunk.rel_path,
                    raw.len()
                )));
            }
            let temp_path = sibling_temp_path(target_path, "jsonl-stage");
            let write_res = (|| -> Result<(), VmError> {
                let mut f = File::create(&temp_path)?;
                f.write_all(raw)?;
                f.sync_all()?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = fs::remove_file(&temp_path);
                return Err(err);
            }
            let written_bytes = raw.len() as u64;
            self.staged_uploads.insert(
                target_path.to_path_buf(),
                StagedUpload {
                    generation: chunk.generation,
                    temp_path,
                    written_bytes,
                    expected_total_bytes: chunk.total_bytes,
                },
            );
            return Ok(MirrorAck {
                generation: chunk.generation,
                offset: written_bytes,
                durable: false,
                target_path: target_path.to_path_buf(),
            });
        }

        let new_offset = if is_truncation_reset {
            // Atomic replacement via same-directory temp file so readers never see partial truncation.
            let tmp_path = sibling_temp_path(target_path, "jsonl");
            let write_res = (|| -> Result<(), VmError> {
                let mut f = File::create(&tmp_path)?;
                f.write_all(raw)?;
                f.sync_all()?;
                drop(f);
                fs::rename(&tmp_path, target_path)?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            raw.len() as u64
        } else {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(target_path)?;
            f.write_all(raw)?;
            f.sync_all()?;
            chunk.offset + raw.len() as u64
        };

        let next_cursor = JsonlCursor {
            generation: chunk.generation,
            offset: new_offset,
        };
        Self::persist_jsonl_cursor(cursor_meta_path, &next_cursor)?;
        self.jsonl_cursors
            .insert(target_path.to_path_buf(), next_cursor);

        Ok(MirrorAck {
            generation: chunk.generation,
            offset: new_offset,
            durable: true,
            target_path: target_path.to_path_buf(),
        })
    }

    fn apply_staged_atomic_chunk(
        &mut self,
        target_path: &Path,
        chunk: &MirrorChunk,
        raw: &[u8],
        forbid_wal_shm: bool,
    ) -> Result<MirrorAck, VmError> {
        if forbid_wal_shm {
            let lower = chunk.rel_path.to_ascii_lowercase();
            if lower.ends_with("-wal") || lower.ends_with("-shm") || lower.ends_with("-journal") {
                return Err(VmError::SessionSync(format!(
                    "refusing to mirror live SQLite sidecar '{}' directly; stream a consistent online backup snapshot instead",
                    chunk.rel_path
                )));
            }
        }

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if chunk.offset == 0 {
            if let Some(prev) = self.staged_uploads.remove(target_path) {
                let _ = fs::remove_file(&prev.temp_path);
            }
            if let Some(expected_total) = chunk.total_bytes
                && (raw.len() as u64) > expected_total
            {
                return Err(VmError::VerificationFailed(format!(
                    "staged backup chunk exceeds declared total_bytes for '{}': expected <= {expected_total}, got {}",
                    chunk.rel_path,
                    raw.len()
                )));
            }
            let temp_path = sibling_temp_path(target_path, "stage");
            let mut f = File::create(&temp_path)?;
            f.write_all(raw)?;
            f.sync_all()?;
            self.staged_uploads.insert(
                target_path.to_path_buf(),
                StagedUpload {
                    generation: chunk.generation,
                    temp_path,
                    written_bytes: raw.len() as u64,
                    expected_total_bytes: chunk.total_bytes,
                },
            );
        } else {
            let stage = self.staged_uploads.get_mut(target_path).ok_or_else(|| {
                VmError::SessionSync(format!(
                    "received non-zero staged offset {} for '{}' without offset=0 start",
                    chunk.offset, chunk.rel_path
                ))
            })?;
            if stage.generation != chunk.generation {
                return Err(VmError::SessionSync(format!(
                    "staged generation mismatch for '{}': active {}, got {}",
                    chunk.rel_path, stage.generation, chunk.generation
                )));
            }
            if stage.written_bytes != chunk.offset {
                return Err(VmError::SessionSync(format!(
                    "non-contiguous staged offset for '{}': expected {}, got {}",
                    chunk.rel_path, stage.written_bytes, chunk.offset
                )));
            }
            if let Some(declared) = chunk.total_bytes {
                if let Some(prev_declared) = stage.expected_total_bytes
                    && prev_declared != declared
                {
                    let bad = self.staged_uploads.remove(target_path).unwrap();
                    let _ = fs::remove_file(&bad.temp_path);
                    return Err(VmError::VerificationFailed(format!(
                        "conflicting staged total_bytes for '{}': previously {prev_declared}, got {declared}",
                        chunk.rel_path
                    )));
                }
                stage.expected_total_bytes = Some(declared);
            }
            let next_written = stage.written_bytes + raw.len() as u64;
            if let Some(expected_total) = stage.expected_total_bytes
                && next_written > expected_total
            {
                let bad = self.staged_uploads.remove(target_path).unwrap();
                let _ = fs::remove_file(&bad.temp_path);
                return Err(VmError::VerificationFailed(format!(
                    "staged backup size exceeded declared total_bytes for '{}': expected {expected_total}, got {next_written}",
                    chunk.rel_path
                )));
            }
            let mut f = OpenOptions::new().append(true).open(&stage.temp_path)?;
            f.write_all(raw)?;
            f.sync_all()?;
            stage.written_bytes = next_written;
        }

        let current_offset = self
            .staged_uploads
            .get(target_path)
            .map_or(0, |s| s.written_bytes);

        if chunk.eof {
            let stage = self
                .staged_uploads
                .remove(target_path)
                .expect("staged entry inserted above");
            if let Some(expected_total) = stage.expected_total_bytes.or(chunk.total_bytes)
                && stage.written_bytes != expected_total
            {
                let _ = fs::remove_file(&stage.temp_path);
                return Err(VmError::VerificationFailed(format!(
                    "staged backup size mismatch for '{}': expected {expected_total}, got {}",
                    chunk.rel_path, stage.written_bytes
                )));
            }
            fs::rename(&stage.temp_path, target_path)?;
            return Ok(MirrorAck {
                generation: chunk.generation,
                offset: stage.written_bytes,
                durable: true,
                target_path: target_path.to_path_buf(),
            });
        }

        Ok(MirrorAck {
            generation: chunk.generation,
            offset: current_offset,
            durable: false,
            target_path: target_path.to_path_buf(),
        })
    }
}

/// Summary report emitted by [`import_host_session_safe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSessionReport {
    pub source_path: PathBuf,
    pub dest_path: PathBuf,
    pub records_processed: usize,
    pub fields_rewritten: usize,
    pub source_sha256: String,
}

/// Safely imports a host JSON/JSONL session file into a separate destination path,
/// performing explicit structured JSON path rewriting (`host_workspace -> guest_workspace`)
/// ONLY on keys declared in [`SessionStoreSpec::path_rewrite_json_keys`], while
/// guaranteeing the original host session file remains 100% untouched.
pub fn import_host_session_safe(
    source_host_file: &Path,
    dest_file: &Path,
    host_workspace: &Path,
    guest_workspace: &str,
    store_spec: &SessionStoreSpec,
) -> Result<ImportSessionReport, VmError> {
    import_host_session_safe_inner(
        source_host_file,
        dest_file,
        host_workspace,
        guest_workspace,
        store_spec,
        || Ok(()),
    )
}

pub(crate) fn import_host_session_safe_inner<F>(
    source_host_file: &Path,
    dest_file: &Path,
    host_workspace: &Path,
    guest_workspace: &str,
    store_spec: &SessionStoreSpec,
    before_commit_hook: F,
) -> Result<ImportSessionReport, VmError>
where
    F: FnOnce() -> Result<(), VmError>,
{
    if source_host_file == dest_file {
        return Err(VmError::SessionSync(
            "import_host_session_safe refuses in-place overwrite (dest_file must differ from source_host_file)".into(),
        ));
    }
    if let (Ok(s_canon), Ok(d_canon)) = (
        fs::canonicalize(source_host_file),
        fs::canonicalize(dest_file),
    ) && s_canon == d_canon
    {
        return Err(VmError::SessionSync(
            "import_host_session_safe refuses in-place overwrite of canonical source file".into(),
        ));
    }

    let guest_root = guest_workspace.trim().trim_end_matches('/');
    if guest_root.is_empty() || !guest_root.starts_with('/') {
        return Err(VmError::InvalidConfig(format!(
            "guest_workspace must be an absolute POSIX path, got '{guest_workspace}'"
        )));
    }

    let meta_before = fs::metadata(source_host_file)?;
    let size_before = meta_before.len();
    let mtime_before = meta_before.modified().ok();
    let raw_bytes = fs::read(source_host_file)?;
    if raw_bytes.len() as u64 != size_before {
        return Err(VmError::SessionSync(
            "source host session file size changed while reading".into(),
        ));
    }
    let source_sha_before = sha256_bytes_hex(&raw_bytes);
    let raw_content = String::from_utf8(raw_bytes)
        .map_err(|e| VmError::SessionSync(format!("host session file is not valid UTF-8: {e}")))?;
    let host_ws_norm = normalize_workspace_prefix(&host_workspace.to_string_lossy());

    let mut records_processed = 0usize;
    let mut fields_rewritten = 0usize;
    let output_text = if raw_content.trim_start().starts_with('{')
        && raw_content.lines().filter(|l| !l.trim().is_empty()).count() == 1
    {
        let mut val: serde_json::Value = serde_json::from_str(raw_content.trim())
            .map_err(|e| VmError::SessionSync(format!("parse host session JSON: {e}")))?;
        fields_rewritten += rewrite_json_keys(
            &mut val,
            store_spec.path_rewrite_json_keys,
            &host_ws_norm,
            guest_root,
        );
        records_processed = 1;
        let mut line = serde_json::to_string(&val)
            .map_err(|e| VmError::SessionSync(format!("serialize rewritten JSON: {e}")))?;
        line.push('\n');
        line
    } else {
        let mut out_lines = Vec::new();
        for (line_idx, line) in raw_content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let mut val: serde_json::Value = serde_json::from_str(line).map_err(|e| {
                VmError::SessionSync(format!(
                    "parse host session JSONL line {}: {e}",
                    line_idx + 1
                ))
            })?;
            fields_rewritten += rewrite_json_keys(
                &mut val,
                store_spec.path_rewrite_json_keys,
                &host_ws_norm,
                guest_root,
            );
            records_processed += 1;
            out_lines
                .push(serde_json::to_string(&val).map_err(|e| {
                    VmError::SessionSync(format!("serialize rewritten JSONL: {e}"))
                })?);
        }
        let mut joined = out_lines.join("\n");
        if !joined.is_empty() {
            joined.push('\n');
        }
        joined
    };

    if let Some(parent) = dest_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = sibling_temp_path(dest_file, "import");
    let commit_res = (|| -> Result<String, VmError> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(output_text.as_bytes())?;
        f.sync_all()?;
        drop(f);

        before_commit_hook()?;

        // Validate source file stability (size, mtime, and SHA-256 unchanged)
        // BEFORE atomically renaming staged output into dest_file.
        let meta_after = fs::metadata(source_host_file)?;
        let size_after = meta_after.len();
        let mtime_after = meta_after.modified().ok();
        let (hashed_size_after, source_sha_after) = sha256_file_hex(source_host_file)?;
        if size_after != size_before
            || hashed_size_after != size_before
            || mtime_after != mtime_before
            || source_sha_after != source_sha_before
        {
            return Err(VmError::SessionSync(
                "source host session file changed during import (aborted before commit)".into(),
            ));
        }

        fs::rename(&tmp_path, dest_file)?;
        Ok(source_sha_after)
    })();

    let source_sha_after = match commit_res {
        Ok(sha) => sha,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    Ok(ImportSessionReport {
        source_path: source_host_file.to_path_buf(),
        dest_path: dest_file.to_path_buf(),
        records_processed,
        fields_rewritten,
        source_sha256: source_sha_after,
    })
}

fn rewrite_json_keys(
    value: &mut serde_json::Value,
    target_keys: &[&str],
    host_ws_norm: &str,
    guest_root: &str,
) -> usize {
    let mut rewritten = 0usize;
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if target_keys.iter().any(|tk| tk == k)
                    && let serde_json::Value::String(path_str) = v
                    && let Some(replaced) =
                        rewrite_workspace_path(path_str, host_ws_norm, guest_root)
                {
                    *path_str = replaced;
                    rewritten += 1;
                    continue;
                }
                rewritten += rewrite_json_keys(v, target_keys, host_ws_norm, guest_root);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                rewritten += rewrite_json_keys(item, target_keys, host_ws_norm, guest_root);
            }
        }
        _ => {}
    }
    rewritten
}

fn normalize_workspace_prefix(raw: &str) -> String {
    raw.replace('\\', "/").trim_end_matches('/').to_string()
}

fn rewrite_workspace_path(candidate: &str, host_ws_norm: &str, guest_root: &str) -> Option<String> {
    if host_ws_norm.is_empty() {
        return None;
    }
    let normalized = candidate.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if trimmed == host_ws_norm {
        return Some(guest_root.to_string());
    }
    if let Some(rest) = normalized.strip_prefix(host_ws_norm)
        && rest.starts_with('/')
    {
        return Some(format!("{guest_root}{rest}"));
    }
    None
}

fn normalize_mirror_relpath(raw: &str) -> Result<PathBuf, VmError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(VmError::SessionSync(format!(
            "invalid session sync relative path '{raw}'"
        )));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VmError::SessionSync(format!(
                    "disallowed path traversal in session sync rel_path '{raw}'"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(VmError::SessionSync(
            "session sync rel_path resolved to empty".into(),
        ));
    }
    Ok(out)
}

fn sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mirror");
    target.with_file_name(format!(".{base}.{tag}.{}.tmp", uuid::Uuid::new_v4()))
}
