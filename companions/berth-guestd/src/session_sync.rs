//! One-way authoritative `home.img` session artifact replicators.
//!
//! - [`JsonlReplicator`]: tracks `(dev, inode, generation, acked_offset)`,
//!   streams ONLY complete newline-terminated JSONL records with SHA-256
//!   checksums, detects truncation and log rotation cleanly, and advances its
//!   durable checkpoint ONLY after `SessionSyncAck { durable: true }`.
//! - [`SqliteBackupReplicator`]: uses `rusqlite::backup::Backup` (SQLite Online
//!   Backup API) to capture a transactionally consistent snapshot into a
//!   private temporary file and streams chunked [`ControlMessage::SessionSyncChunk`]
//!   frames with SHA-256 checksums — NEVER copying raw live `.db`, `.db-wal`,
//!   or `.db-shm` files.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use berth_protocol::{ControlMessage, SyncArtifactKind};
use rusqlite::{Connection, OpenFlags, backup::Backup};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;
use tracing::warn;

/// Default raw byte cap per `SessionSyncChunk` (64 KiB raw -> ~87 KiB base64,
/// safely beneath `MAX_CONTROL_JSON_BYTES` = 256 KiB).
pub const DEFAULT_SYNC_CHUNK_BYTES: usize = 64 * 1024;

/// Standard agent session artifact roots under `home_dir` auto-discovered by
/// `berth-guestd` at startup and during sync cycles.
pub const DEFAULT_AGENT_SESSION_DIRS: &[(&str, &str)] = &[
    (".claude/projects", "claude"),
    (".codex/sessions", "codex"),
    (".gemini/antigravity-cli", "agy"),
    (".grok/sessions", "grok"),
];

const MAX_DISCOVERY_DEPTH: usize = 8;
const MAX_DISCOVERY_FILES: usize = 4096;

/// Configured guest session artifact source kind replicated on
/// `SessionSyncRequest` and during final graceful `Shutdown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncSourceKind {
    Jsonl,
    Sqlite,
}

/// Configured file under `home_dir` tracked by the daemon's session sync engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSourceConfig {
    pub account_key: String,
    pub provider: String,
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub kind: SyncSourceKind,
}

/// Outstanding in-flight sync batch awaiting a correlated durable `SessionSyncAck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSyncBatch {
    pub source_id: String,
    pub rel_path: String,
    pub generation: u64,
    pub offset: u64,
}

/// Errors returned by [`JsonlReplicator`], [`SqliteBackupReplicator`], and
/// chunk reassembly helpers.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("SQLite backup error for {path}: {source}")]
    Sqlite {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },

    #[error("refusing raw copy of live SQLite auxiliary file: {0}")]
    ForbiddenRawSqliteAuxFile(PathBuf),

    #[error("unknown tracked path for ACK: {0}")]
    UnknownTrackedPath(String),

    #[error("invalid ACK offset {ack_offset} exceeds in-flight end offset {in_flight_end}")]
    AckOffsetOutOfBounds { ack_offset: u64, in_flight_end: u64 },

    #[error("unmatched SessionSyncAck for generation={generation}, offset={offset}")]
    UnmatchedSyncAck { generation: u64, offset: u64 },

    #[error("chunk integrity failure: {0}")]
    ChunkIntegrity(String),
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Durable checkpoint for a tracked JSONL file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonlCheckpoint {
    pub dev: u64,
    pub inode: u64,
    pub generation: u64,
    pub acked_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingJsonlBatch {
    generation: u64,
    end_offset: u64,
}

#[derive(Debug, Clone)]
struct TrackedJsonlFile {
    checkpoint: JsonlCheckpoint,
    in_flight: Option<PendingJsonlBatch>,
}

/// Result of polling a JSONL file for newly completed records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonlPollResult {
    pub generation: u64,
    pub rotated_or_truncated: bool,
    pub start_offset: u64,
    pub end_offset: u64,
    pub chunks: Vec<ControlMessage>,
}

/// Incremental, newline-safe JSONL replicator with durable-ACK checkpointing.
#[derive(Debug)]
pub struct JsonlReplicator {
    account_key: String,
    provider: String,
    chunk_size: usize,
    generation_allocator: Option<Arc<AtomicU64>>,
    files: BTreeMap<String, TrackedJsonlFile>,
}

impl JsonlReplicator {
    #[must_use]
    pub fn new(account_key: impl Into<String>, provider: impl Into<String>) -> Self {
        Self::with_chunk_size(account_key, provider, DEFAULT_SYNC_CHUNK_BYTES)
    }

    #[must_use]
    pub fn with_chunk_size(
        account_key: impl Into<String>,
        provider: impl Into<String>,
        chunk_size: usize,
    ) -> Self {
        Self {
            account_key: account_key.into(),
            provider: provider.into(),
            chunk_size: chunk_size.clamp(128, DEFAULT_SYNC_CHUNK_BYTES),
            generation_allocator: None,
            files: BTreeMap::new(),
        }
    }

    /// Attaches a shared monotonic generation allocator so every file and
    /// rotation receives a globally unique generation across concurrent sources.
    #[must_use]
    pub fn with_generation_allocator(mut self, allocator: Arc<AtomicU64>) -> Self {
        self.generation_allocator = Some(allocator);
        self
    }

    pub fn set_account_key(&mut self, account_key: impl Into<String>) {
        self.account_key = account_key.into();
    }

    fn allocate_generation(&self, prev: Option<u64>) -> u64 {
        if let Some(alloc) = &self.generation_allocator {
            alloc.fetch_add(1, Ordering::Relaxed)
        } else {
            prev.map_or(1, |g| g.saturating_add(1))
        }
    }

    /// Returns the durable checkpoint for `rel_path`, if tracked.
    #[must_use]
    pub fn checkpoint(&self, rel_path: &str) -> Option<JsonlCheckpoint> {
        self.files.get(rel_path).map(|f| f.checkpoint)
    }

    /// Reads newly completed (`\n`-terminated) JSONL bytes from `abs_path` and
    /// produces [`ControlMessage::SessionSyncChunk`] messages without advancing
    /// the durable checkpoint.
    ///
    /// Incomplete trailing lines (not ending in `\n`) are held back until the
    /// writer finishes them. File rotation (different `(dev, inode)`) or
    /// truncation (`len < acked_offset`) increments `generation` and restarts
    /// cleanly from offset `0`.
    pub fn poll_file(
        &mut self,
        rel_path: &str,
        abs_path: &Path,
    ) -> Result<JsonlPollResult, SyncError> {
        let meta = fs::metadata(abs_path).map_err(|source| SyncError::Io {
            path: abs_path.to_path_buf(),
            source,
        })?;
        let (dev, inode) = file_dev_ino(&meta);
        let file_len = meta.len();

        let mut rotated_or_truncated = false;
        let next_gen = if let Some(existing) = self.files.get(rel_path) {
            if existing.checkpoint.dev != dev
                || existing.checkpoint.inode != inode
                || file_len < existing.checkpoint.acked_offset
            {
                rotated_or_truncated = true;
                Some(self.allocate_generation(Some(existing.checkpoint.generation)))
            } else {
                None
            }
        } else {
            Some(self.allocate_generation(None))
        };

        let entry = match self.files.get_mut(rel_path) {
            Some(existing) => {
                if let Some(new_gen) = next_gen {
                    existing.checkpoint = JsonlCheckpoint {
                        dev,
                        inode,
                        generation: new_gen,
                        acked_offset: 0,
                    };
                    existing.in_flight = None;
                }
                existing
            }
            None => self
                .files
                .entry(rel_path.to_string())
                .or_insert(TrackedJsonlFile {
                    checkpoint: JsonlCheckpoint {
                        dev,
                        inode,
                        generation: next_gen.unwrap_or(1),
                        acked_offset: 0,
                    },
                    in_flight: None,
                }),
        };

        let generation = entry.checkpoint.generation;
        let start_offset = entry.checkpoint.acked_offset;
        if file_len <= start_offset {
            return Ok(JsonlPollResult {
                generation,
                rotated_or_truncated,
                start_offset,
                end_offset: start_offset,
                chunks: Vec::new(),
            });
        }

        let mut file = File::open(abs_path).map_err(|source| SyncError::Io {
            path: abs_path.to_path_buf(),
            source,
        })?;
        file.seek(SeekFrom::Start(start_offset))
            .map_err(|source| SyncError::Io {
                path: abs_path.to_path_buf(),
                source,
            })?;

        let to_read = usize::try_from(file_len - start_offset).unwrap_or(usize::MAX);
        let mut buf = vec![0u8; to_read];
        let n = read_up_to(&mut file, &mut buf).map_err(|source| SyncError::Io {
            path: abs_path.to_path_buf(),
            source,
        })?;
        buf.truncate(n);

        // Emit ONLY complete newline-terminated JSONL records!
        let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
            return Ok(JsonlPollResult {
                generation,
                rotated_or_truncated,
                start_offset,
                end_offset: start_offset,
                chunks: Vec::new(),
            });
        };

        let complete = &buf[..=last_nl];
        let end_offset = start_offset + complete.len() as u64;
        let chunks = slice_jsonl_into_chunks(
            &self.account_key,
            &self.provider,
            rel_path,
            generation,
            start_offset,
            end_offset,
            complete,
            self.chunk_size,
        );

        entry.in_flight = Some(PendingJsonlBatch {
            generation,
            end_offset,
        });

        Ok(JsonlPollResult {
            generation,
            rotated_or_truncated,
            start_offset,
            end_offset,
            chunks,
        })
    }

    /// Applies a host `SessionSyncAck` for `rel_path`.
    ///
    /// The checkpoint advances ONLY when `durable == true`, `generation`
    /// matches the current generation, and `offset` lies within the in-flight
    /// range. Returns `Ok(true)` if the checkpoint advanced.
    pub fn apply_ack(
        &mut self,
        rel_path: &str,
        generation: u64,
        offset: u64,
        durable: bool,
    ) -> Result<bool, SyncError> {
        let entry = self
            .files
            .get_mut(rel_path)
            .ok_or_else(|| SyncError::UnknownTrackedPath(rel_path.to_string()))?;

        if !durable || generation != entry.checkpoint.generation {
            return Ok(false);
        }

        if offset <= entry.checkpoint.acked_offset {
            return Ok(false);
        }

        let Some(pending) = entry.in_flight else {
            return Err(SyncError::AckOffsetOutOfBounds {
                ack_offset: offset,
                in_flight_end: entry.checkpoint.acked_offset,
            });
        };
        if pending.generation != generation || offset > pending.end_offset {
            return Err(SyncError::AckOffsetOutOfBounds {
                ack_offset: offset,
                in_flight_end: pending.end_offset,
            });
        }

        entry.checkpoint.acked_offset = offset;
        if offset == pending.end_offset {
            entry.in_flight = None;
        }
        Ok(true)
    }
}

#[allow(clippy::too_many_arguments)]
fn slice_jsonl_into_chunks(
    account_key: &str,
    provider: &str,
    rel_path: &str,
    generation: u64,
    start_offset: u64,
    end_offset: u64,
    complete: &[u8],
    chunk_size: usize,
) -> Vec<ControlMessage> {
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos < complete.len() {
        let remaining = complete.len() - pos;
        let slice_len = if remaining <= chunk_size {
            remaining
        } else {
            // Prefer splitting on a newline boundary within chunk_size.
            match complete[pos..pos + chunk_size]
                .iter()
                .rposition(|&b| b == b'\n')
            {
                Some(nl_idx) => nl_idx + 1,
                None => chunk_size,
            }
        };
        let slice = &complete[pos..pos + slice_len];
        let chunk_offset = start_offset + pos as u64;
        pos += slice_len;
        let eof = pos == complete.len();

        chunks.push(ControlMessage::SessionSyncChunk {
            account_key: account_key.to_string(),
            provider: provider.to_string(),
            kind: SyncArtifactKind::Transcript,
            rel_path: rel_path.to_string(),
            generation,
            offset: chunk_offset,
            total_bytes: Some(end_offset),
            sha256_hex: sha256_hex(slice),
            data_b64: BASE64_STD.encode(slice),
            eof,
        });
    }
    chunks
}

/// Snapshot batch produced by [`SqliteBackupReplicator::snapshot_and_chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSnapshotBatch {
    pub generation: u64,
    pub total_bytes: u64,
    pub whole_sha256_hex: String,
    pub chunks: Vec<ControlMessage>,
}

/// Online SQLite snapshot replicator powered by `rusqlite::backup::Backup`.
#[derive(Debug)]
pub struct SqliteBackupReplicator {
    account_key: String,
    provider: String,
    staging_dir: PathBuf,
    chunk_size: usize,
    pages_per_step: i32,
    step_sleep: Duration,
    generation_allocator: Option<Arc<AtomicU64>>,
    next_generation: u64,
    last_durable_generation: u64,
    last_durable_offset: u64,
}

impl SqliteBackupReplicator {
    pub fn new(
        account_key: impl Into<String>,
        provider: impl Into<String>,
        staging_dir: PathBuf,
    ) -> Result<Self, SyncError> {
        fs::create_dir_all(&staging_dir).map_err(|source| SyncError::Io {
            path: staging_dir.clone(),
            source,
        })?;
        Ok(Self {
            account_key: account_key.into(),
            provider: provider.into(),
            staging_dir,
            chunk_size: DEFAULT_SYNC_CHUNK_BYTES,
            pages_per_step: 64,
            step_sleep: Duration::from_millis(5),
            generation_allocator: None,
            next_generation: 1,
            last_durable_generation: 0,
            last_durable_offset: 0,
        })
    }

    /// Attaches a shared monotonic generation allocator so every snapshot
    /// receives a globally unique generation across concurrent sources.
    #[must_use]
    pub fn with_generation_allocator(mut self, allocator: Arc<AtomicU64>) -> Self {
        self.generation_allocator = Some(allocator);
        self
    }

    pub fn set_account_key(&mut self, account_key: impl Into<String>) {
        self.account_key = account_key.into();
    }

    #[must_use]
    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.clamp(512, DEFAULT_SYNC_CHUNK_BYTES);
        self
    }

    #[must_use]
    pub fn with_backup_pacing(mut self, pages_per_step: i32, step_sleep: Duration) -> Self {
        self.pages_per_step = pages_per_step.max(1);
        self.step_sleep = step_sleep;
        self
    }

    #[must_use]
    pub fn last_durable_generation(&self) -> u64 {
        self.last_durable_generation
    }

    #[must_use]
    pub fn last_durable_offset(&self) -> u64 {
        self.last_durable_offset
    }

    /// Takes an online consistent SQLite backup of `source_db_path` into a
    /// private temporary snapshot file via `rusqlite::backup::Backup`, then
    /// splits the snapshot into SHA-256-verified `SessionSyncChunk`s.
    ///
    /// Refuses live WAL/SHM/journal auxiliary files so raw unsafe copies can
    /// never happen.
    pub fn snapshot_and_chunk(
        &mut self,
        rel_path: &str,
        source_db_path: &Path,
    ) -> Result<SqliteSnapshotBatch, SyncError> {
        if is_sqlite_aux_file(source_db_path) {
            return Err(SyncError::ForbiddenRawSqliteAuxFile(
                source_db_path.to_path_buf(),
            ));
        }

        let snapshot_file =
            NamedTempFile::new_in(&self.staging_dir).map_err(|source| SyncError::Io {
                path: self.staging_dir.clone(),
                source,
            })?;
        let snapshot_path = snapshot_file.path().to_path_buf();

        // Scope both SQLite connections so the snapshot file is fully flushed
        // and closed before we read and hash it.
        {
            let src_conn = Connection::open_with_flags(
                source_db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|source| SyncError::Sqlite {
                path: source_db_path.to_path_buf(),
                source,
            })?;
            src_conn
                .busy_timeout(Duration::from_secs(5))
                .map_err(|source| SyncError::Sqlite {
                    path: source_db_path.to_path_buf(),
                    source,
                })?;

            let mut dst_conn =
                Connection::open(&snapshot_path).map_err(|source| SyncError::Sqlite {
                    path: snapshot_path.clone(),
                    source,
                })?;
            dst_conn
                .busy_timeout(Duration::from_secs(5))
                .map_err(|source| SyncError::Sqlite {
                    path: snapshot_path.clone(),
                    source,
                })?;

            let backup =
                Backup::new(&src_conn, &mut dst_conn).map_err(|source| SyncError::Sqlite {
                    path: source_db_path.to_path_buf(),
                    source,
                })?;
            backup
                .run_to_completion(self.pages_per_step, self.step_sleep, None)
                .map_err(|source| SyncError::Sqlite {
                    path: source_db_path.to_path_buf(),
                    source,
                })?;
        }

        let snapshot_bytes = fs::read(&snapshot_path).map_err(|source| SyncError::Io {
            path: snapshot_path.clone(),
            source,
        })?;
        // Temp snapshot file is cleaned up immediately on drop.
        drop(snapshot_file);

        let generation = if let Some(alloc) = &self.generation_allocator {
            alloc.fetch_add(1, Ordering::Relaxed)
        } else {
            let g = self.next_generation;
            self.next_generation = self.next_generation.saturating_add(1);
            g
        };

        let total_bytes = snapshot_bytes.len() as u64;
        let whole_sha256_hex = sha256_hex(&snapshot_bytes);
        let mut chunks = Vec::new();

        if snapshot_bytes.is_empty() {
            chunks.push(ControlMessage::SessionSyncChunk {
                account_key: self.account_key.clone(),
                provider: self.provider.clone(),
                kind: SyncArtifactKind::Database,
                rel_path: rel_path.to_string(),
                generation,
                offset: 0,
                total_bytes: Some(0),
                sha256_hex: whole_sha256_hex.clone(),
                data_b64: String::new(),
                eof: true,
            });
        } else {
            let mut offset = 0usize;
            while offset < snapshot_bytes.len() {
                let end = (offset + self.chunk_size).min(snapshot_bytes.len());
                let slice = &snapshot_bytes[offset..end];
                let eof = end == snapshot_bytes.len();
                chunks.push(ControlMessage::SessionSyncChunk {
                    account_key: self.account_key.clone(),
                    provider: self.provider.clone(),
                    kind: SyncArtifactKind::Database,
                    rel_path: rel_path.to_string(),
                    generation,
                    offset: offset as u64,
                    total_bytes: Some(total_bytes),
                    sha256_hex: sha256_hex(slice),
                    data_b64: BASE64_STD.encode(slice),
                    eof,
                });
                offset = end;
            }
        }

        Ok(SqliteSnapshotBatch {
            generation,
            total_bytes,
            whole_sha256_hex,
            chunks,
        })
    }

    /// Records a durable host ACK for a streamed SQLite snapshot generation.
    pub fn apply_ack(&mut self, generation: u64, offset: u64, durable: bool) -> bool {
        if !durable || generation < self.last_durable_generation {
            return false;
        }
        if generation > self.last_durable_generation || offset > self.last_durable_offset {
            self.last_durable_generation = generation;
            self.last_durable_offset = offset;
            return true;
        }
        false
    }
}

/// Canonicalizes provider aliases so `claude`/`claude-code`/`cc`, `codex`/`cod`,
/// `agy`/`antigravity`, and `grok`/`xai` match cleanly on `SessionSyncRequest`.
#[must_use]
pub fn canonical_provider_name(provider: &str) -> String {
    match provider.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-code" | "cc" => "claude".to_string(),
        "codex" | "cod" => "codex".to_string(),
        "agy" | "antigravity" | "antigravity-cli" => "agy".to_string(),
        "grok" | "xai" => "grok".to_string(),
        other => other.to_string(),
    }
}

/// Returns `true` if `source_provider` matches `filter` (empty filter matches all).
#[must_use]
pub fn provider_matches(source_provider: &str, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    source_provider == filter
        || canonical_provider_name(source_provider) == canonical_provider_name(filter)
}

/// Discovers standard agent session files under `home_dir` across
/// `.claude/projects`, `.codex/sessions`, `.gemini/antigravity-cli`, and
/// `.grok/sessions`.
///
/// Skips symlinks and SQLite live auxiliary files (`-wal`, `-shm`, `-journal`)
/// and bounds traversal depth/count for safety.
#[must_use]
pub fn discover_default_sync_sources(home_dir: &Path, account_key: &str) -> Vec<SyncSourceConfig> {
    let mut discovered = Vec::new();
    let mut visited_files = 0usize;

    for &(rel_root, provider) in DEFAULT_AGENT_SESSION_DIRS {
        let root_path = home_dir.join(rel_root);
        let Ok(root_meta) = fs::symlink_metadata(&root_path) else {
            continue;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            continue;
        }

        let mut stack: Vec<(PathBuf, usize)> = vec![(root_path, 0)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_DISCOVERY_DEPTH || visited_files >= MAX_DISCOVERY_FILES {
                break;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if visited_files >= MAX_DISCOVERY_FILES {
                    break;
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if depth < MAX_DISCOVERY_DEPTH {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                if !meta.is_file() || is_sqlite_aux_file(&path) {
                    continue;
                }

                let kind = match path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    Some("jsonl") => SyncSourceKind::Jsonl,
                    Some("db" | "sqlite" | "sqlite3") => SyncSourceKind::Sqlite,
                    _ => continue,
                };

                let Ok(rel) = path.strip_prefix(home_dir) else {
                    continue;
                };
                let rel_posix = rel
                    .components()
                    .filter_map(|c| c.as_os_str().to_str())
                    .collect::<Vec<_>>()
                    .join("/");
                if rel_posix.is_empty() {
                    continue;
                }

                discovered.push(SyncSourceConfig {
                    account_key: account_key.to_string(),
                    provider: provider.to_string(),
                    rel_path: rel_posix,
                    abs_path: path,
                    kind,
                });
                visited_files += 1;
            }
        }
    }

    discovered.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    discovered
}

struct ManagedSyncSource {
    source_id: String,
    config: SyncSourceConfig,
    auto_discovered: bool,
    jsonl: Option<JsonlReplicator>,
    sqlite: Option<SqliteBackupReplicator>,
}

/// Multi-source session sync coordinator that tracks exact in-flight batches
/// keyed by `(generation, offset)` + `source_id` so `SessionSyncAck` advances
/// ONLY the matching source and never broadcasts across concurrent files.
pub struct SessionSyncCoordinator {
    staging_dir: PathBuf,
    next_generation: Arc<AtomicU64>,
    sources: BTreeMap<String, ManagedSyncSource>,
    abs_to_source_id: BTreeMap<PathBuf, String>,
    pending_batches: BTreeMap<(u64, u64), PendingSyncBatch>,
}

impl SessionSyncCoordinator {
    #[must_use]
    pub fn new(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            next_generation: Arc::new(AtomicU64::new(1)),
            sources: BTreeMap::new(),
            abs_to_source_id: BTreeMap::new(),
            pending_batches: BTreeMap::new(),
        }
    }

    /// Registers a configured sync source if not already tracked by `abs_path`.
    /// Returns the assigned `source_id`.
    pub fn register_source(&mut self, cfg: SyncSourceConfig, auto_discovered: bool) -> String {
        if let Some(existing_id) = self.abs_to_source_id.get(&cfg.abs_path) {
            return existing_id.clone();
        }
        let source_id = format!("{}:{}", cfg.provider, cfg.rel_path);
        let gen_alloc = Arc::clone(&self.next_generation);
        let (jsonl, sqlite) = match cfg.kind {
            SyncSourceKind::Jsonl => (
                Some(
                    JsonlReplicator::new(cfg.account_key.clone(), cfg.provider.clone())
                        .with_generation_allocator(gen_alloc),
                ),
                None,
            ),
            SyncSourceKind::Sqlite => (
                None,
                SqliteBackupReplicator::new(
                    cfg.account_key.clone(),
                    cfg.provider.clone(),
                    self.staging_dir.clone(),
                )
                .map(|r| r.with_generation_allocator(gen_alloc))
                .ok(),
            ),
        };
        self.abs_to_source_id
            .insert(cfg.abs_path.clone(), source_id.clone());
        self.sources.insert(
            source_id.clone(),
            ManagedSyncSource {
                source_id: source_id.clone(),
                config: cfg,
                auto_discovered,
                jsonl,
                sqlite,
            },
        );
        source_id
    }

    /// Updates `account_key` for sources bound to the placeholder `"default"` account.
    pub fn bind_default_account_key(&mut self, account_key: &str) {
        if account_key.is_empty() {
            return;
        }
        for src in self.sources.values_mut() {
            if (src.auto_discovered || src.config.account_key == "default")
                && src.config.account_key == "default"
            {
                src.config.account_key = account_key.to_string();
                if let Some(rep) = &mut src.jsonl {
                    rep.set_account_key(account_key);
                }
                if let Some(rep) = &mut src.sqlite {
                    rep.set_account_key(account_key);
                }
            }
        }
    }

    /// Scans standard agent session directories under `home_dir` and registers
    /// any newly created files without disturbing existing checkpoints.
    pub fn refresh_discovered_sources(&mut self, home_dir: &Path, account_key: &str) -> usize {
        let acct = if account_key.is_empty() {
            "default"
        } else {
            account_key
        };
        let discovered = discover_default_sync_sources(home_dir, acct);
        let before = self.sources.len();
        for cfg in discovered {
            self.register_source(cfg, true);
        }
        self.sources.len().saturating_sub(before)
    }

    /// Returns all currently tracked source IDs.
    #[must_use]
    pub fn source_ids(&self) -> Vec<String> {
        self.sources.keys().cloned().collect()
    }

    /// Returns the durable JSONL checkpoint for `source_id`, if tracked.
    #[must_use]
    pub fn jsonl_checkpoint(&self, source_id: &str) -> Option<JsonlCheckpoint> {
        let src = self.sources.get(source_id)?;
        src.jsonl.as_ref()?.checkpoint(&src.config.rel_path)
    }

    /// Returns a snapshot of all outstanding unacknowledged in-flight batches.
    #[must_use]
    pub fn pending_batches(&self) -> Vec<PendingSyncBatch> {
        self.pending_batches.values().cloned().collect()
    }

    /// Polls all matching sources and records exact [`PendingSyncBatch`] entries
    /// keyed by `(generation, offset)` for every emitted batch.
    pub fn poll_matching(
        &mut self,
        account_filter: Option<&str>,
        provider_filter: Option<&str>,
        since_generation: u64,
    ) -> Vec<ControlMessage> {
        if let Some(acct) = account_filter
            && !acct.is_empty()
        {
            self.bind_default_account_key(acct);
        }

        let mut all_chunks = Vec::new();
        let mut new_pending: Vec<(bool, PendingSyncBatch)> = Vec::new();

        for src in self.sources.values_mut() {
            if let Some(acct) = account_filter
                && !acct.is_empty()
                && src.config.account_key != acct
            {
                continue;
            }
            if let Some(prov) = provider_filter
                && !provider_matches(&src.config.provider, prov)
            {
                continue;
            }
            if !src.config.abs_path.exists() {
                continue;
            }

            if let Some(rep) = &mut src.jsonl {
                match rep.poll_file(&src.config.rel_path, &src.config.abs_path) {
                    Ok(poll) if !poll.chunks.is_empty() && poll.generation >= since_generation => {
                        let prune_old = poll.rotated_or_truncated;
                        for chunk in &poll.chunks {
                            if let Some(end_off) = chunk_end_offset(chunk) {
                                new_pending.push((
                                    prune_old,
                                    PendingSyncBatch {
                                        source_id: src.source_id.clone(),
                                        rel_path: src.config.rel_path.clone(),
                                        generation: poll.generation,
                                        offset: end_off,
                                    },
                                ));
                            }
                        }
                        new_pending.push((
                            prune_old,
                            PendingSyncBatch {
                                source_id: src.source_id.clone(),
                                rel_path: src.config.rel_path.clone(),
                                generation: poll.generation,
                                offset: poll.end_offset,
                            },
                        ));
                        all_chunks.extend(poll.chunks);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(
                            path = %src.config.abs_path.display(),
                            error = %err,
                            "jsonl sync poll failed"
                        );
                    }
                }
            } else if let Some(rep) = &mut src.sqlite {
                match rep.snapshot_and_chunk(&src.config.rel_path, &src.config.abs_path) {
                    Ok(batch)
                        if !batch.chunks.is_empty() && batch.generation >= since_generation =>
                    {
                        for chunk in &batch.chunks {
                            if let Some(end_off) = chunk_end_offset(chunk) {
                                new_pending.push((
                                    false,
                                    PendingSyncBatch {
                                        source_id: src.source_id.clone(),
                                        rel_path: src.config.rel_path.clone(),
                                        generation: batch.generation,
                                        offset: end_off,
                                    },
                                ));
                            }
                        }
                        new_pending.push((
                            false,
                            PendingSyncBatch {
                                source_id: src.source_id.clone(),
                                rel_path: src.config.rel_path.clone(),
                                generation: batch.generation,
                                offset: batch.total_bytes,
                            },
                        ));
                        all_chunks.extend(batch.chunks);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(
                            path = %src.config.abs_path.display(),
                            error = %err,
                            "sqlite backup sync failed"
                        );
                    }
                }
            }
        }

        for (prune_old, batch) in new_pending {
            if prune_old {
                self.pending_batches.retain(|_, existing| {
                    !(existing.source_id == batch.source_id
                        && existing.generation < batch.generation)
                });
            }
            self.pending_batches
                .insert((batch.generation, batch.offset), batch);
        }

        all_chunks
    }

    /// Applies a host `SessionSyncAck` ONLY to the exact matching in-flight
    /// [`PendingSyncBatch`] keyed by `(generation, offset)`.
    ///
    /// - Unmatched `(generation, offset)` returns `Err(SyncError::UnmatchedSyncAck)`
    ///   and leaves every source checkpoint untouched.
    /// - `durable == false` keeps the batch pending and returns `Ok(None)`.
    /// - `durable == true` advances ONLY the matched `source_id` and removes
    ///   its acknowledged/superseded pending batches.
    pub fn apply_ack(
        &mut self,
        generation: u64,
        offset: u64,
        durable: bool,
    ) -> Result<Option<PendingSyncBatch>, SyncError> {
        let key = (generation, offset);
        let Some(matched) = self.pending_batches.get(&key).cloned() else {
            return Err(SyncError::UnmatchedSyncAck { generation, offset });
        };

        if !durable {
            return Ok(None);
        }

        let src = self
            .sources
            .get_mut(&matched.source_id)
            .ok_or_else(|| SyncError::UnknownTrackedPath(matched.source_id.clone()))?;

        if let Some(rep) = &mut src.jsonl {
            rep.apply_ack(&matched.rel_path, generation, offset, true)?;
        } else if let Some(rep) = &mut src.sqlite {
            let _ = rep.apply_ack(generation, offset, true);
        }

        self.pending_batches.retain(|_, b| {
            !(b.source_id == matched.source_id && b.generation == generation && b.offset <= offset)
        });

        Ok(Some(matched))
    }
}

fn chunk_end_offset(msg: &ControlMessage) -> Option<u64> {
    let ControlMessage::SessionSyncChunk {
        offset, data_b64, ..
    } = msg
    else {
        return None;
    };
    let decoded_len = BASE64_STD.decode(data_b64).ok()?.len() as u64;
    Some(offset.saturating_add(decoded_len))
}

/// Reassembles a contiguous sequence of [`ControlMessage::SessionSyncChunk`]
/// messages, verifying per-chunk SHA-256 checksums, offset continuity, and EOF.
pub fn reassemble_sync_chunks(chunks: &[ControlMessage]) -> Result<(Vec<u8>, String), SyncError> {
    if chunks.is_empty() {
        return Err(SyncError::ChunkIntegrity("no chunks provided".to_string()));
    }

    let mut out = Vec::new();
    let mut expected_offset: Option<u64> = None;
    let mut expected_gen: Option<u64> = None;
    let mut saw_eof = false;

    for msg in chunks {
        let ControlMessage::SessionSyncChunk {
            generation,
            offset,
            total_bytes,
            sha256_hex: expected_sha,
            data_b64,
            eof,
            ..
        } = msg
        else {
            return Err(SyncError::ChunkIntegrity(
                "non-SessionSyncChunk message in chunk stream".to_string(),
            ));
        };

        if saw_eof {
            return Err(SyncError::ChunkIntegrity(
                "received extra chunk after eof=true".to_string(),
            ));
        }

        if let Some(prev_gen) = expected_gen {
            if *generation != prev_gen {
                return Err(SyncError::ChunkIntegrity(format!(
                    "generation mismatch: expected {prev_gen}, got {generation}"
                )));
            }
        } else {
            expected_gen = Some(*generation);
        }

        if let Some(exp_off) = expected_offset
            && *offset != exp_off
        {
            return Err(SyncError::ChunkIntegrity(format!(
                "offset discontinuity: expected {exp_off}, got {offset}"
            )));
        }

        let decoded = BASE64_STD.decode(data_b64).map_err(|e| {
            SyncError::ChunkIntegrity(format!("invalid base64 at offset {offset}: {e}"))
        })?;
        let actual_sha = sha256_hex(&decoded);
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            return Err(SyncError::ChunkIntegrity(format!(
                "SHA-256 mismatch at offset {offset}: expected {expected_sha}, got {actual_sha}"
            )));
        }

        out.extend_from_slice(&decoded);
        let next_off = offset + decoded.len() as u64;
        expected_offset = Some(next_off);

        if *eof {
            if let Some(total) = total_bytes
                && next_off != *total
            {
                return Err(SyncError::ChunkIntegrity(format!(
                    "eof offset {next_off} does not match total_bytes {total}"
                )));
            }
            saw_eof = true;
        }
    }

    if !saw_eof {
        return Err(SyncError::ChunkIntegrity(
            "chunk sequence ended without eof=true".to_string(),
        ));
    }

    let whole_sha = sha256_hex(&out);
    Ok((out, whole_sha))
}

fn is_sqlite_aux_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with("-wal") || lower.ends_with("-shm") || lower.ends_with("-journal")
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(unix)]
fn file_dev_ino(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_dev_ino(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    #[test]
    fn jsonl_replicator_streams_complete_lines_checks_durable_ack_and_recovers_rotation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("session.jsonl");
        let rel = "projects/p1/session.jsonl";

        // Write 2 complete lines + 1 incomplete trailing line (no newline yet).
        {
            let mut f = File::create(&log_path).expect("create");
            f.write_all(b"{\"seq\":1}\n{\"seq\":2}\n{\"seq\":3,\"partial\"")
                .expect("write");
        }

        let mut rep = JsonlReplicator::with_chunk_size("acct-1", "claude-code", 128);
        let p1 = rep.poll_file(rel, &log_path).expect("poll 1");
        assert!(!p1.rotated_or_truncated);
        assert_eq!(p1.generation, 1);
        assert_eq!(p1.start_offset, 0);
        let expected_first = b"{\"seq\":1}\n{\"seq\":2}\n";
        assert_eq!(p1.end_offset, expected_first.len() as u64);

        let (bytes1, _) = reassemble_sync_chunks(&p1.chunks).expect("reassemble 1");
        assert_eq!(bytes1, expected_first);

        // Non-durable ACK MUST NOT advance checkpoint.
        assert!(
            !rep.apply_ack(rel, 1, p1.end_offset, false)
                .expect("nondurable ack")
        );
        assert_eq!(rep.checkpoint(rel).expect("cp").acked_offset, 0);

        // Re-polling before durable ACK re-emits from offset 0 (zero data loss).
        let p1_retry = rep.poll_file(rel, &log_path).expect("poll retry");
        assert_eq!(p1_retry.start_offset, 0);
        assert_eq!(p1_retry.end_offset, p1.end_offset);

        // Durable ACK advances checkpoint.
        assert!(
            rep.apply_ack(rel, 1, p1.end_offset, true)
                .expect("durable ack")
        );
        assert_eq!(rep.checkpoint(rel).expect("cp").acked_offset, p1.end_offset);

        // Finish line 3 with newline.
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .expect("open append");
            f.write_all(b":true}\n").expect("append");
        }
        let p2 = rep.poll_file(rel, &log_path).expect("poll 2");
        assert_eq!(p2.generation, 1);
        assert_eq!(p2.start_offset, p1.end_offset);
        let (bytes2, _) = reassemble_sync_chunks(&p2.chunks).expect("reassemble 2");
        assert_eq!(bytes2, b"{\"seq\":3,\"partial\":true}\n");
        assert!(rep.apply_ack(rel, 1, p2.end_offset, true).expect("ack 2"));

        // Truncate file to shorter length -> generation bumps to 2 and restarts from 0!
        fs::write(&log_path, b"{\"truncated\":true}\n").expect("truncate");
        let p3 = rep.poll_file(rel, &log_path).expect("poll 3");
        assert!(p3.rotated_or_truncated);
        assert_eq!(p3.generation, 2);
        assert_eq!(p3.start_offset, 0);
        let (bytes3, _) = reassemble_sync_chunks(&p3.chunks).expect("reassemble 3");
        assert_eq!(bytes3, b"{\"truncated\":true}\n");
        assert!(rep.apply_ack(rel, 2, p3.end_offset, true).expect("ack 3"));

        // Rotate file via rename to a new inode -> generation bumps to 3 even if larger!
        let rotated_tmp = tmp.path().join("session.jsonl.new");
        fs::write(
            &rotated_tmp,
            b"{\"rotated\":1}\n{\"rotated\":2}\n{\"rotated\":3}\n",
        )
        .expect("write rotated");
        fs::rename(&rotated_tmp, &log_path).expect("rename rotate");

        let p4 = rep.poll_file(rel, &log_path).expect("poll 4");
        assert!(p4.rotated_or_truncated);
        assert_eq!(p4.generation, 3);
        assert_eq!(p4.start_offset, 0);
        let (bytes4, _) = reassemble_sync_chunks(&p4.chunks).expect("reassemble 4");
        assert_eq!(
            bytes4,
            b"{\"rotated\":1}\n{\"rotated\":2}\n{\"rotated\":3}\n"
        );

        // Out-of-bounds ACK offset beyond in-flight end MUST be rejected.
        assert!(matches!(
            rep.apply_ack(rel, 3, p4.end_offset + 100, true),
            Err(SyncError::AckOffsetOutOfBounds { .. })
        ));
    }

    #[test]
    fn jsonl_replicator_splits_large_batches_into_multiple_verified_chunks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("multi.jsonl");
        let mut expected = Vec::new();
        for i in 0..12 {
            let line = format!("{{\"idx\":{i},\"payload\":\"{}\"}}\n", "a".repeat(40));
            expected.extend_from_slice(line.as_bytes());
        }
        fs::write(&log_path, &expected).expect("write multi");

        let mut rep = JsonlReplicator::with_chunk_size("acct-1", "codex", 128);
        let poll = rep.poll_file("codex/multi.jsonl", &log_path).expect("poll");
        assert!(
            poll.chunks.len() >= 4,
            "expected multi-chunk split, got {}",
            poll.chunks.len()
        );
        let (reassembled, _) = reassemble_sync_chunks(&poll.chunks).expect("reassemble");
        assert_eq!(reassembled, expected);
    }

    #[test]
    fn sqlite_backup_replicator_produces_consistent_snapshot_under_concurrent_wal_writer() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("state.db");
        let staging_dir = tmp.path().join("staging");

        // Initialize WAL-mode SQLite database with strict relational invariant:
        // every transaction inserts a matching pair into `batches` and `items`.
        {
            let conn = Connection::open(&db_path).expect("open init");
            conn.pragma_update(None, "journal_mode", "WAL")
                .expect("enable WAL");
            conn.execute_batch(
                "CREATE TABLE batches (id INTEGER PRIMARY KEY, total_items INTEGER NOT NULL);
                 CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id INTEGER NOT NULL, payload TEXT NOT NULL);",
            )
            .expect("create schema");
            conn.execute("INSERT INTO batches (id, total_items) VALUES (1, 3)", [])
                .expect("seed batch");
            for i in 0..3 {
                conn.execute(
                    "INSERT INTO items (batch_id, payload) VALUES (1, ?1)",
                    [format!("seed-{i}")],
                )
                .expect("seed item");
            }
        }

        // Reject raw WAL/SHM auxiliary paths fail-closed.
        let mut rep = SqliteBackupReplicator::new("acct-1", "opencode", staging_dir.clone())
            .expect("replicator")
            .with_chunk_size(4096)
            .with_backup_pacing(4, Duration::from_millis(1));
        assert!(matches!(
            rep.snapshot_and_chunk("state.db-wal", &tmp.path().join("state.db-wal")),
            Err(SyncError::ForbiddenRawSqliteAuxFile(_))
        ));
        assert!(matches!(
            rep.snapshot_and_chunk("state.db-shm", &tmp.path().join("state.db-shm")),
            Err(SyncError::ForbiddenRawSqliteAuxFile(_))
        ));

        // Spawn concurrent WAL writer committing atomic multi-row transactions.
        let stop = Arc::new(AtomicBool::new(false));
        let committed = Arc::new(AtomicU64::new(1));
        let stop_w = Arc::clone(&stop);
        let committed_w = Arc::clone(&committed);
        let db_path_w = db_path.clone();

        let writer = std::thread::spawn(move || {
            let mut conn = Connection::open(&db_path_w).expect("writer open");
            conn.busy_timeout(Duration::from_secs(5))
                .expect("writer busy_timeout");
            let mut batch_id = 2i64;
            while !stop_w.load(Ordering::Relaxed) && batch_id <= 120 {
                let tx = conn.transaction().expect("begin tx");
                tx.execute(
                    "INSERT INTO batches (id, total_items) VALUES (?1, 3)",
                    [batch_id],
                )
                .expect("insert batch");
                for i in 0..3 {
                    tx.execute(
                        "INSERT INTO items (batch_id, payload) VALUES (?1, ?2)",
                        rusqlite::params![
                            batch_id,
                            format!("b{batch_id}-item-{i}-{}", "x".repeat(64))
                        ],
                    )
                    .expect("insert item");
                }
                tx.commit().expect("commit tx");
                committed_w.store(batch_id as u64, Ordering::Relaxed);
                batch_id += 1;
                std::thread::sleep(Duration::from_millis(1));
            }
        });

        // Wait until writer has committed some live WAL transactions.
        while committed.load(Ordering::Relaxed) < 10 {
            std::thread::sleep(Duration::from_millis(2));
        }

        // Capture multiple online snapshots while concurrent WAL writes happen.
        let mut last_gen = 0;
        for _ in 0..3 {
            let batch = rep
                .snapshot_and_chunk("opencode/state.db", &db_path)
                .expect("online backup snapshot");
            assert!(batch.generation > last_gen);
            last_gen = batch.generation;
            assert!(!batch.chunks.is_empty());

            let (raw_db, whole_sha) =
                reassemble_sync_chunks(&batch.chunks).expect("reassemble snapshot");
            assert_eq!(whole_sha, batch.whole_sha256_hex);
            assert_eq!(raw_db.len() as u64, batch.total_bytes);

            // Restore snapshot into a standalone DB file (no WAL/SHM!) and
            // verify PRAGMA integrity_check == ok AND relational invariants!
            let restored_path = tmp.path().join(format!("restored-{last_gen}.db"));
            fs::write(&restored_path, &raw_db).expect("write restored db");

            let check_conn = Connection::open(&restored_path).expect("open restored");
            let integrity: String = check_conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .expect("integrity_check");
            assert_eq!(integrity, "ok");

            let batch_count: i64 = check_conn
                .query_row("SELECT COUNT(*) FROM batches", [], |r| r.get(0))
                .expect("count batches");
            let item_count: i64 = check_conn
                .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
                .expect("count items");
            assert!(batch_count >= 1);
            assert_eq!(
                item_count,
                batch_count * 3,
                "snapshot violated transactional consistency: {batch_count} batches vs {item_count} items"
            );

            assert!(rep.apply_ack(batch.generation, batch.total_bytes, true));
        }

        stop.store(true, Ordering::Relaxed);
        writer.join().expect("writer join");

        // Ensure staging dir has no leaked temporary snapshot files.
        let leftover: Vec<_> = fs::read_dir(&staging_dir)
            .expect("readdir staging")
            .collect();
        assert!(leftover.is_empty(), "temporary backup snapshot leaked");
    }

    #[test]
    fn concurrent_jsonl_sources_ack_file_a_at_100_never_advances_file_b_and_rejects_unmatched() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file_a = tmp.path().join("a.jsonl");
        let file_b = tmp.path().join("b.jsonl");

        // Construct File A with EXACTLY 100 bytes ending in '\n' and File B with 100 bytes
        // (matching offset 100 on both files simultaneously to stress-test disambiguation!).
        let payload_a = format!("{{\"src\":\"A\",\"pad\":\"{}\"}}\n", "a".repeat(79));
        let payload_b = format!("{{\"src\":\"B\",\"pad\":\"{}\"}}\n", "b".repeat(79));
        assert_eq!(payload_a.len(), 100);
        assert_eq!(payload_b.len(), 100);
        fs::write(&file_a, &payload_a).expect("write a");
        fs::write(&file_b, &payload_b).expect("write b");

        let mut coord = SessionSyncCoordinator::new(tmp.path().join("staging"));
        let id_a = coord.register_source(
            SyncSourceConfig {
                account_key: "acct-1".to_string(),
                provider: "claude".to_string(),
                rel_path: ".claude/projects/p1/a.jsonl".to_string(),
                abs_path: file_a.clone(),
                kind: SyncSourceKind::Jsonl,
            },
            false,
        );
        let id_b = coord.register_source(
            SyncSourceConfig {
                account_key: "acct-1".to_string(),
                provider: "claude".to_string(),
                rel_path: ".claude/projects/p1/b.jsonl".to_string(),
                abs_path: file_b.clone(),
                kind: SyncSourceKind::Jsonl,
            },
            false,
        );

        let chunks = coord.poll_matching(Some("acct-1"), Some("claude"), 0);
        assert_eq!(chunks.len(), 2);

        let batch_a = coord
            .pending_batches()
            .into_iter()
            .find(|b| b.source_id == id_a)
            .expect("pending batch for File A");
        let batch_b = coord
            .pending_batches()
            .into_iter()
            .find(|b| b.source_id == id_b)
            .expect("pending batch for File B");
        assert_eq!(batch_a.offset, 100);
        assert_eq!(batch_b.offset, 100);
        assert_ne!(
            batch_a.generation, batch_b.generation,
            "concurrent sources must carry distinct generations for unambiguous ACK correlation"
        );

        // Non-durable ACK for File A does not advance either file.
        assert_eq!(
            coord
                .apply_ack(batch_a.generation, 100, false)
                .expect("nondurable"),
            None
        );
        assert_eq!(coord.jsonl_checkpoint(&id_a).unwrap().acked_offset, 0);
        assert_eq!(coord.jsonl_checkpoint(&id_b).unwrap().acked_offset, 0);

        // Durable ACK for File A at offset 100 advances ONLY File A — NEVER File B!
        let acked = coord
            .apply_ack(batch_a.generation, 100, true)
            .expect("durable ack A")
            .expect("matched batch A");
        assert_eq!(acked.source_id, id_a);
        assert_eq!(coord.jsonl_checkpoint(&id_a).unwrap().acked_offset, 100);
        assert_eq!(
            coord.jsonl_checkpoint(&id_b).unwrap().acked_offset,
            0,
            "ACKing File A at offset 100 MUST NEVER advance File B's checkpoint"
        );

        // Re-sending the already-consumed ACK or an unknown generation/offset is rejected cleanly!
        assert!(matches!(
            coord.apply_ack(batch_a.generation, 100, true),
            Err(SyncError::UnmatchedSyncAck { .. })
        ));
        assert!(matches!(
            coord.apply_ack(999, 100, true),
            Err(SyncError::UnmatchedSyncAck {
                generation: 999,
                offset: 100
            })
        ));
        assert!(matches!(
            coord.apply_ack(batch_b.generation, 50, true),
            Err(SyncError::UnmatchedSyncAck { .. })
        ));
        assert_eq!(coord.jsonl_checkpoint(&id_b).unwrap().acked_offset, 0);

        // Next poll re-emits ONLY File B (File A is durably caught up at 100).
        let retry_chunks = coord.poll_matching(Some("acct-1"), Some("claude"), 0);
        assert_eq!(retry_chunks.len(), 1);
        assert!(matches!(
            &retry_chunks[0],
            ControlMessage::SessionSyncChunk { rel_path, .. } if rel_path == ".claude/projects/p1/b.jsonl"
        ));

        // Now ACK File B explicitly -> File B advances cleanly to 100.
        let acked_b = coord
            .apply_ack(batch_b.generation, 100, true)
            .expect("durable ack B")
            .expect("matched batch B");
        assert_eq!(acked_b.source_id, id_b);
        assert_eq!(coord.jsonl_checkpoint(&id_b).unwrap().acked_offset, 100);
        assert!(coord.pending_batches().is_empty());
    }

    #[test]
    fn discovers_standard_agent_session_directories_and_skips_symlinks_and_sqlite_aux() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();

        let claude_log = home.join(".claude/projects/proj1/s1.jsonl");
        let codex_log = home.join(".codex/sessions/2026/12/23/rollout.jsonl");
        let agy_db = home.join(".gemini/antigravity-cli/conversations/c1.db");
        let agy_wal = home.join(".gemini/antigravity-cli/conversations/c1.db-wal");
        let agy_shm = home.join(".gemini/antigravity-cli/conversations/c1.db-shm");
        let grok_log = home.join(".grok/sessions/g1.jsonl");

        for p in [
            &claude_log,
            &codex_log,
            &agy_db,
            &agy_wal,
            &agy_shm,
            &grok_log,
        ] {
            fs::create_dir_all(p.parent().unwrap()).expect("mkdir");
            fs::write(p, b"data\n").expect("write");
        }

        // Plant a symlink inside `.claude/projects` pointing outside home_dir -> MUST be skipped!
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside-secret.jsonl");
            fs::write(&outside, b"secret\n").expect("write outside");
            std::os::unix::fs::symlink(&outside, home.join(".claude/projects/proj1/escape.jsonl"))
                .expect("symlink");
        }

        let found = discover_default_sync_sources(home, "acct-auto");
        let summary: Vec<(&str, &str, SyncSourceKind)> = found
            .iter()
            .map(|s| (s.provider.as_str(), s.rel_path.as_str(), s.kind))
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "claude",
                    ".claude/projects/proj1/s1.jsonl",
                    SyncSourceKind::Jsonl
                ),
                (
                    "codex",
                    ".codex/sessions/2026/12/23/rollout.jsonl",
                    SyncSourceKind::Jsonl
                ),
                (
                    "agy",
                    ".gemini/antigravity-cli/conversations/c1.db",
                    SyncSourceKind::Sqlite
                ),
                ("grok", ".grok/sessions/g1.jsonl", SyncSourceKind::Jsonl),
            ]
        );
    }
}
