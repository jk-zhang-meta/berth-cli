//! Host-authoritative session projection and fail-closed live write-back store (`v8.7.0`).
//!
//! Deep module encapsulating the complete bidirectional lifecycle between host
//! native agent stores (`~/.claude/projects/<encoded-host-cwd>/`,
//! `~/.codex/sessions/YYYY/MM/DD/`, `~/.grok/sessions/<group>/`) and each
//! Micro-VM launch's ephemeral per-session phantom directory:
//!
//! 1. **Project-In (`HostSessionProjection::prepare`)**:
//!    - Discovers ALL native host sessions matching `(agent, exact canonical host workspace)`
//!      across all accounts.
//!    - Transcripts `<= store_spec.same_sid_max_bytes` (16 MiB) are projected directly
//!      with their **exact native UUID**, preserving `thinking.signature`, message UUIDs,
//!      compaction boundaries, and `mtime`, while stripping `store_spec.strip_record_types`
//!      (e.g. Claude `session-owner`) and rewriting ONLY declared top-level + explicit
//!      nested structural JSON workspace paths (`host_workspace -> /workspace`).
//!    - Giant transcripts `> same_sid_max_bytes` (e.g. 184–231 MiB legacy Claude logs)
//!      are rendered once into a private cache under `<state_dir>/compact-cache/` via
//!      `claude_code_ir` and projected under a deterministic fork UUID WITHOUT writing
//!      anything to host native storage unless the user actually resumes & modifies them.
//! 2. **Fail-Closed Live Write-Back (`HostSessionProjection::apply_chunk`)**:
//!    - The guest NEVER chooses a host filesystem destination: every incoming
//!      `SessionSyncChunk` `rel_path` is strictly validated against per-provider grammar
//!      and mapped by the host onto anchored native destinations (`openat` + `O_NOFOLLOW`
//!      + regular-file + `nlink == 1` + `0600` + `sync_all` + parent dir `fsync`).
//!    - Independent `guest_committed` vs `host_committed` byte cursors guarantee the
//!      original host prefix of resumed sessions stays byte-for-byte untouched while
//!      only newly appended lines are reverse-rewritten (`/workspace -> host_workspace`)
//!      and durably appended.
//!    - External host modifications or guest truncation/rewrites preserve BOTH histories
//!      by writing an independent sibling conflict fork rather than clobbering either.
//!    - Duplicate retries after dropped ACKs are deduplicated idempotently without
//!      appending duplicate turns.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use berth_protocol::{ControlMessage, SyncArtifactKind};
use serde_json::Value;
use uuid::Uuid;

use crate::agent_adapter::{SessionPersistenceMode, SessionStoreSpec};
use crate::cage_fs::{append_regular_file_under_anchor, write_regular_file_under_anchor};
use crate::providers::claude_code::{ClaudeCode, project_dir_key};
use crate::providers::{Provider, WriteOptions};
use crate::vm::backend::{VmError, sha256_bytes_hex};

/// Maximum number of host sessions projected into one ephemeral VM phantom.
pub const MAX_PROJECTED_SESSIONS: usize = 40;
/// Aggregate projected bytes cap per launch (160 MiB, comfortably below 256 MiB phantom tmpfs).
pub const MAX_PROJECTED_TOTAL_BYTES: u64 = 160 * 1024 * 1024;
/// Tighter direct same-SID cap (4 MiB) for non-priority background Claude sessions
/// (not explicitly requested via `--resume <sid>` and not the single most recent
/// session) so large inactive sibling transcripts compact lazily instead of bloating
/// VM seeding and Claude's `--resume` picker startup.
pub const NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size of a single streamed write-back batch (48 MiB).
const MAX_SINGLE_WRITEBACK_BATCH_BYTES: usize = 48 * 1024 * 1024;
/// Maximum size of a single host-authoritative transcript written back from guest (128 MiB).
const MAX_HOST_TRANSCRIPT_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum size of a single sidecar metadata or attachment blob (4 MiB).
const MAX_HOST_SIDECAR_BYTES: usize = 4 * 1024 * 1024;
/// Revision tag for the private compact-fork projection cache.
const COMPACT_CACHE_REV: u32 = 1;
/// Fixed UUID v5 namespace for deterministic giant-session compact fork IDs.
const COMPACT_FORK_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6e, 0x3b, 0x91, 0x4c, 0x2d, 0x8a, 0x4f, 0x17, 0x9c, 0x55, 0x10, 0x8e, 0x4b, 0x72, 0xd1, 0x09,
]);

/// Inputs to [`HostSessionProjection::prepare`].
pub struct ProjectionPrepareParams<'a> {
    pub state_dir: &'a Path,
    pub real_home: &'a Path,
    pub host_workspace: &'a Path,
    pub agent_id: &'a str,
    pub store_spec: SessionStoreSpec,
    pub priority_resume_id: Option<&'a str>,
    /// When `true` (`--no-host-sessions`), skips projecting existing host
    /// transcripts into the ephemeral phantom while still accepting live
    /// write-back for new sessions created during this launch.
    pub skip_project_in: bool,
}

/// One prepared file ready to stream into the guest session phantom via `SeedHomeFileChunk`.
#[derive(Debug, Clone)]
pub struct ProjectedSeedFile {
    pub guest_rel_path: String,
    pub payload: Vec<u8>,
    pub sha256_hex: String,
    pub mtime_secs: Option<i64>,
    pub is_priority: bool,
    /// Original host session ID represented by this file (for diagnostics & `--resume` mapping).
    pub source_session_id: String,
    /// Effective guest session ID inside the VM phantom (same as `source_session_id`
    /// for direct projection, or derived fork UUID for giant `>16 MiB` transcripts).
    pub guest_session_id: String,
}

/// Result of applying one incoming `SessionSyncChunk` on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionApplyOutcome {
    /// Intermediate chunk (`eof == false`) buffered and verified; await final chunk.
    Buffered,
    /// Batch durably committed to host native store (or already committed on retry);
    /// caller should send `SessionSyncAck { generation, offset, durable }`.
    Ack {
        generation: u64,
        offset: u64,
        durable: bool,
        host_path: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    head_sha256: String,
    tail_sha256: String,
    full_sha256: String,
}

#[derive(Debug, Clone)]
enum ArtifactMode {
    /// Projected directly with identical native SID; appends go straight to `host_path`.
    DirectSameSid,
    /// Giant host file projected via privately cached compact fork; materialized as an
    /// independent native host file ONLY when the guest actually appends to it.
    LazyCompactFork {
        compact_guest_bytes: Vec<u8>,
        materialized: bool,
    },
    /// Brand-new file created inside the guest VM and persisted directly on the host.
    GuestCreated,
    /// Brand-new guest transcript whose initial records were stripped (e.g. only
    /// Claude `session-owner` lines); tracked without creating an empty host file
    /// until substantive content arrives.
    PendingHostCreate,
}

#[derive(Debug, Clone)]
struct TrackedArtifact {
    mode: ArtifactMode,
    anchor_dir: PathBuf,
    rel_dirs: Vec<String>,
    filename: String,
    host_path: PathBuf,
    guest_committed: u64,
    host_committed: u64,
    host_identity: Option<FileIdentity>,
    /// Private shadow copy under `<state_dir>/projection-shadows/<launch_id>/`
    /// mirroring the exact committed host bytes of this artifact so even total
    /// external host truncation/deletion preserves 100% of previously committed
    /// turns in a sibling conflict fork (cleaned up on Drop, zero RAM overhead).
    shadow_path: Option<PathBuf>,
    /// First JSONL record (bounded to 256 KiB) from the original host file as a
    /// secondary fallback diagnostic.
    fallback_header_bytes: Vec<u8>,
    last_acked_gen_off: Option<(u64, u64)>,
    codex_indexed: bool,
    /// When a Claude transcript or subagent was conflict-forked under a fresh
    /// session UUID, subsequent contiguous deltas must also rewrite top-level
    /// `"sessionId"` to this fork UUID.
    rewritten_session_id: Option<String>,
    /// Canonical host session ID represented by this artifact (updated on fork).
    host_session_id: String,
}

#[derive(Debug, Clone)]
struct PendingChunkBuffer {
    kind: SyncArtifactKind,
    start_offset: u64,
    expected_next_offset: u64,
    expected_total_bytes: Option<u64>,
    buf: Vec<u8>,
}

/// Retained metadata for an exclusive transcript creation whose file bytes were
/// written and synced to disk, but whose parent-directory `fsync` failed. Allows
/// an immutable guest retry to verify on-disk bytes and retry parent sync on the
/// exact created file (whether primary or conflict fork) without duplicating it.
#[derive(Debug, Clone)]
struct PendingCreateSync {
    rel_dirs: Vec<String>,
    filename: String,
    host_path: PathBuf,
    committed_bytes: Vec<u8>,
    committed_sha256: String,
    retry_key: String,
    forked_sid: Option<String>,
    migrated_grok_companions: Vec<(String, Vec<u8>)>,
}

/// Host-authoritative session projection & live write-back state for one VM launch.
pub struct HostSessionProjection {
    /// Resolved provider-native root (e.g. `$CLAUDE_HOME`/`$CLAUDE_CONFIG_DIR`/
    /// `~/.claude`, `$CODEX_HOME`/`~/.codex`, `$GROK_HOME`/`~/.grok`).
    provider_home_dir: PathBuf,
    state_dir: PathBuf,
    shadow_dir: PathBuf,
    host_workspace: PathBuf,
    host_workspace_norm: String,
    agent_id: String,
    store_spec: SessionStoreSpec,
    codex_native_provider: String,
    seeds: Vec<ProjectedSeedFile>,
    /// Maps requested giant host SID -> derived compact fork SID for `--resume`.
    resume_sid_remaps: BTreeMap<String, String>,
    /// Maps original guest session ID -> host conflict-fork session ID (for Claude
    /// and Grok so sidecars, attachments, metadata, and future deltas stay together).
    session_fork_map: BTreeMap<String, String>,
    /// Session-scoped reservation for an in-progress Grok fork (e.g. when the first
    /// artifact wrote to disk in fork A and failed parent-dir fsync before routing
    /// committed) so sibling Grok artifacts resolve to the EXACT same fork A!
    pending_grok_fork_map: BTreeMap<String, (Vec<String>, String)>,
    /// Explicit error if `priority_resume_id` was requested but could not be seeded.
    priority_resume_error: Option<String>,
    artifacts: BTreeMap<String, TrackedArtifact>,
    pending_chunks: BTreeMap<(String, u64), PendingChunkBuffer>,
    pending_create_sync: BTreeMap<String, PendingCreateSync>,
    /// Verified `(len, sha256)` snapshots of Claude sidecar files written by THIS
    /// projection during partial fork migrations so retries ONLY replace our own
    /// stale copies and NEVER overwrite independently modified destinations (R9 P1-04).
    migrated_claude_sidecars: HashMap<PathBuf, (u64, String)>,
    committed_host_paths: BTreeSet<PathBuf>,
    /// Host session IDs created or durably updated during THIS launch (used for
    /// launch-owned 409 rebind instead of scanning unrelated sibling sessions).
    committed_session_ids: BTreeSet<String>,
}

impl HostSessionProjection {
    /// Plans and prepares the ephemeral guest projection directly from native
    /// host storage for `(agent_id, host_workspace)`.
    pub fn prepare(params: ProjectionPrepareParams<'_>) -> Self {
        Self::prepare_with_provider_home(params, None)
    }

    /// Variant of [`Self::prepare`] accepting an explicit provider root directory
    /// (for relocated `CLAUDE_HOME`/`CLAUDE_CONFIG_DIR`/`CODEX_HOME`/`GROK_HOME`).
    pub fn prepare_with_provider_home(
        params: ProjectionPrepareParams<'_>,
        provider_home_override: Option<&Path>,
    ) -> Self {
        let canonical_ws = canonical_workspace_path(params.host_workspace);
        let host_ws_norm = normalize_workspace_prefix(&canonical_ws.to_string_lossy());
        let provider_home_dir = provider_home_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| resolve_native_provider_home(params.agent_id, params.real_home));
        let codex_native_provider = if params.agent_id == "codex" {
            detect_host_codex_model_provider_in_codex_home(&provider_home_dir)
        } else {
            detect_host_codex_model_provider(params.real_home)
        };

        let shadow_dir = params.state_dir.join("projection-shadows").join(format!(
            "{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));

        let mut projection = Self {
            provider_home_dir,
            state_dir: params.state_dir.to_path_buf(),
            shadow_dir,
            host_workspace: canonical_ws.clone(),
            host_workspace_norm: host_ws_norm,
            agent_id: params.agent_id.to_string(),
            store_spec: params.store_spec,
            codex_native_provider,
            seeds: Vec::new(),
            resume_sid_remaps: BTreeMap::new(),
            session_fork_map: BTreeMap::new(),
            pending_grok_fork_map: BTreeMap::new(),
            priority_resume_error: None,
            artifacts: BTreeMap::new(),
            pending_chunks: BTreeMap::new(),
            pending_create_sync: BTreeMap::new(),
            migrated_claude_sidecars: HashMap::new(),
            committed_host_paths: BTreeSet::new(),
            committed_session_ids: BTreeSet::new(),
        };

        let has_explicit_resume = params
            .priority_resume_id
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if params.store_spec.persistence != SessionPersistenceMode::HostAuthoritativePhantom
            || (params.skip_project_in && !has_explicit_resume)
        {
            return projection;
        }

        let only_priority = params.skip_project_in;
        let mut total_projected_bytes = 0u64;
        match params.agent_id {
            "claude" => projection.prepare_claude(
                params.priority_resume_id,
                only_priority,
                &mut total_projected_bytes,
            ),
            "codex" => projection.prepare_codex(
                params.priority_resume_id,
                only_priority,
                &mut total_projected_bytes,
            ),
            "grok" => projection.prepare_grok(
                params.priority_resume_id,
                only_priority,
                &mut total_projected_bytes,
            ),
            _ => {}
        }

        projection
    }

    /// Returns an actionable error if an explicit `--resume <id>` was requested
    /// but its primary host transcript could not be seeded into the VM phantom.
    #[must_use]
    pub fn priority_resume_error(&self) -> Option<&str> {
        self.priority_resume_error.as_deref()
    }

    /// Returns host session IDs created or durably updated during this launch.
    #[must_use]
    pub fn committed_session_ids(&self) -> &BTreeSet<String> {
        &self.committed_session_ids
    }

    /// Returns the active session fork mapping (`orig/prev SID -> forked SID`).
    #[must_use]
    pub fn session_fork_map(&self) -> &BTreeMap<String, String> {
        &self.session_fork_map
    }

    /// Resolves a session ID forward through the active fork map (unbounded
    /// cycle-detected resolution across arbitrarily long conflict chains).
    #[must_use]
    pub fn resolve_active_fork_sid<'a>(&'a self, sid: &'a str) -> &'a str {
        let mut cur = sid.trim();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        while visited.insert(cur) {
            let Some(next) = self.session_fork_map.get(cur).map(String::as_str) else {
                break;
            };
            if next == cur {
                break;
            }
            cur = next;
        }
        cur
    }

    /// Returns the final active host session IDs owned by this launch (mapping any
    /// superseded pre-fork IDs forward to their final active fork ID).
    #[must_use]
    pub fn active_committed_session_ids(&self) -> BTreeSet<String> {
        self.committed_session_ids
            .iter()
            .map(|sid| self.resolve_active_fork_sid(sid).to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn has_materialized_artifact_for_sid(&self, sid: &str) -> bool {
        self.artifacts
            .values()
            .any(|a| a.host_session_id == sid && !matches!(a.mode, ArtifactMode::PendingHostCreate))
    }

    fn record_session_fork_chain(&mut self, orig_sid: &str, prev_sid: &str, fork_sid: &str) {
        if fork_sid.is_empty() {
            return;
        }
        // Flatten any existing chains pointing at `orig_sid` or `prev_sid` directly
        // to `fork_sid` so arbitrarily long conflict chains resolve in O(1).
        for target in self.session_fork_map.values_mut() {
            if (!orig_sid.is_empty() && target == orig_sid)
                || (!prev_sid.is_empty() && target == prev_sid)
            {
                *target = fork_sid.to_string();
            }
        }
        if !orig_sid.is_empty() && orig_sid != fork_sid {
            self.session_fork_map
                .insert(orig_sid.to_string(), fork_sid.to_string());
        }
        if !prev_sid.is_empty() && prev_sid != fork_sid {
            self.session_fork_map
                .insert(prev_sid.to_string(), fork_sid.to_string());
        }
    }

    /// Returns the ordered list of projected seed files to stream to guestd.
    #[must_use]
    pub fn seed_items(&self) -> &[ProjectedSeedFile] {
        &self.seeds
    }

    /// If `requested_sid` corresponded to a short prefix or a giant (`>16 MiB`)
    /// host transcript projected under a deterministic compact fork UUID, returns
    /// the terminal effective guest UUID (chasing arbitrarily long chains with
    /// cycle detection).
    #[must_use]
    pub fn remap_resume_session_id(&self, requested_sid: &str) -> Option<&str> {
        let mut cur = requested_sid.trim();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut remapped: Option<&str> = None;
        while visited.insert(cur) {
            let Some(next) = self.resume_sid_remaps.get(cur).map(String::as_str) else {
                break;
            };
            if next == cur {
                break;
            }
            remapped = Some(next);
            cur = next;
        }
        remapped
    }

    /// Returns all host native session paths durably written during this launch.
    #[must_use]
    pub fn committed_host_paths(&self) -> &BTreeSet<PathBuf> {
        &self.committed_host_paths
    }

    /// Validates and applies one incoming `ControlMessage::SessionSyncChunk`
    /// received over `ChannelKind::SessionSync`.
    pub fn apply_chunk(&mut self, msg: &ControlMessage) -> Result<ProjectionApplyOutcome, VmError> {
        let ControlMessage::SessionSyncChunk {
            provider,
            kind,
            rel_path,
            generation,
            offset,
            total_bytes,
            sha256_hex: expected_sha,
            data_b64,
            eof,
            ..
        } = msg
        else {
            return Err(VmError::SessionSync(
                "expected ControlMessage::SessionSyncChunk".into(),
            ));
        };

        // Never accept tombstones or raw SQLite DB overwrites into host native home!
        if matches!(
            kind,
            SyncArtifactKind::Tombstone | SyncArtifactKind::Database
        ) {
            return Err(VmError::SessionSync(format!(
                "disallowed artifact kind {kind:?} for host-authoritative write-back"
            )));
        }
        if !provider_alias_matches(provider, &self.agent_id) {
            return Err(VmError::SessionSync(format!(
                "provider mismatch on write-back: expected '{}', got '{provider}'",
                self.agent_id
            )));
        }

        // Ignore non-session Grok files (such as group-level `prompt_history.jsonl`)
        // gracefully so existing guest images that scan all `*.jsonl` files under
        // `.grok/sessions/` do not enter infinite 250ms retry loops or fail drain.
        if self.agent_id == "grok" && is_ignored_grok_non_session_path(rel_path) {
            let raw = BASE64
                .decode(data_b64)
                .map_err(|e| VmError::VerificationFailed(format!("invalid base64 chunk: {e}")))?;
            let actual_sha = sha256_bytes_hex(&raw);
            if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                return Err(VmError::VerificationFailed(format!(
                    "chunk SHA-256 mismatch for '{rel_path}': expected {expected_sha}, got {actual_sha}"
                )));
            }
            if !*eof {
                return Ok(ProjectionApplyOutcome::Buffered);
            }
            return Ok(ProjectionApplyOutcome::Ack {
                generation: *generation,
                offset: offset.saturating_add(raw.len() as u64),
                durable: true,
                host_path: None,
            });
        }

        // Strict host-side destination resolution BEFORE accepting payload bytes!
        let dest = self.resolve_authorized_host_destination(rel_path, *kind)?;

        let raw = BASE64
            .decode(data_b64)
            .map_err(|e| VmError::VerificationFailed(format!("invalid base64 chunk: {e}")))?;
        let actual_sha = sha256_bytes_hex(&raw);
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            return Err(VmError::VerificationFailed(format!(
                "chunk SHA-256 mismatch for '{rel_path}': expected {expected_sha}, got {actual_sha}"
            )));
        }

        let max_batch = match kind {
            SyncArtifactKind::Transcript => MAX_SINGLE_WRITEBACK_BATCH_BYTES,
            SyncArtifactKind::Metadata | SyncArtifactKind::Attachment => MAX_HOST_SIDECAR_BYTES,
            SyncArtifactKind::Database | SyncArtifactKind::Tombstone => unreachable!(),
        };

        // Drop stale incomplete buffers for the same path if guest started a new generation.
        self.pending_chunks
            .retain(|(p, g), _| p != rel_path || *g == *generation);

        let key = (rel_path.clone(), *generation);
        let assembled = if !*eof {
            let check = {
                let entry =
                    self.pending_chunks
                        .entry(key.clone())
                        .or_insert_with(|| PendingChunkBuffer {
                            kind: *kind,
                            start_offset: *offset,
                            expected_next_offset: *offset,
                            expected_total_bytes: *total_bytes,
                            buf: Vec::new(),
                        });
                if entry.kind != *kind || entry.expected_next_offset != *offset {
                    Err(format!(
                        "non-contiguous chunk offset for '{rel_path}' gen={generation}: expected {}, got {offset}",
                        entry.expected_next_offset
                    ))
                } else if entry.buf.len().saturating_add(raw.len()) > max_batch {
                    Err(format!(
                        "write-back batch for '{rel_path}' exceeds {max_batch} byte limit"
                    ))
                } else {
                    entry.buf.extend_from_slice(&raw);
                    entry.expected_next_offset = offset.saturating_add(raw.len() as u64);
                    Ok(())
                }
            };
            if let Err(msg) = check {
                self.pending_chunks.remove(&key);
                return Err(VmError::SessionSync(msg));
            }
            return Ok(ProjectionApplyOutcome::Buffered);
        } else if let Some(mut pending) = self.pending_chunks.remove(&key) {
            if pending.kind != *kind || pending.expected_next_offset != *offset {
                return Err(VmError::SessionSync(format!(
                    "non-contiguous final chunk offset for '{rel_path}' gen={generation}: expected {}, got {offset}",
                    pending.expected_next_offset
                )));
            }
            if pending.buf.len().saturating_add(raw.len()) > max_batch {
                return Err(VmError::SessionSync(format!(
                    "write-back batch for '{rel_path}' exceeds {max_batch} byte limit"
                )));
            }
            pending.buf.extend_from_slice(&raw);
            let end_offset = offset.saturating_add(raw.len() as u64);
            if let Some(declared) = pending.expected_total_bytes.or(*total_bytes)
                && declared != end_offset
            {
                return Err(VmError::VerificationFailed(format!(
                    "final batch end offset {end_offset} does not match declared total_bytes {declared} for '{rel_path}'"
                )));
            }
            (pending.start_offset, end_offset, pending.buf)
        } else {
            if raw.len() > max_batch {
                return Err(VmError::SessionSync(format!(
                    "single write-back chunk for '{rel_path}' exceeds {max_batch} byte limit"
                )));
            }
            let end_offset = offset.saturating_add(raw.len() as u64);
            if let Some(declared) = *total_bytes
                && declared != end_offset
            {
                return Err(VmError::VerificationFailed(format!(
                    "chunk end offset {end_offset} does not match declared total_bytes {declared} for '{rel_path}'"
                )));
            }
            (*offset, end_offset, raw)
        };

        let (start_offset, end_offset, bytes) = assembled;
        self.commit_assembled_batch(
            rel_path,
            *kind,
            *generation,
            start_offset,
            end_offset,
            &bytes,
            dest,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_assembled_batch(
        &mut self,
        rel_path: &str,
        kind: SyncArtifactKind,
        generation: u64,
        start_offset: u64,
        end_offset: u64,
        raw_bytes: &[u8],
        dest: AuthorizedHostDest,
    ) -> Result<ProjectionApplyOutcome, VmError> {
        // Idempotent retry handling for append-based transcripts/metadata: if we
        // already durably committed this exact `(generation, end_offset)`, re-ACK
        // without appending duplicate turns.
        // Attachments (`SyncArtifactKind::Attachment`) deliberately bypass this
        // shortcut and ALWAYS verify on-disk length + SHA-256 under the lock!
        if kind != SyncArtifactKind::Attachment
            && let Some(existing) = self.artifacts.get(rel_path)
            && existing.last_acked_gen_off == Some((generation, end_offset))
        {
            return Ok(ProjectionApplyOutcome::Ack {
                generation,
                offset: end_offset,
                durable: true,
                host_path: Some(existing.host_path.clone()),
            });
        }

        match kind {
            SyncArtifactKind::Metadata => {
                // Grok `summary.json`: serialize through the actual tracked or active
                // session-level lock so metadata writes never race with transcript
                // writes or forks, and follow any active Grok directory fork mapping.
                // R8 P1-01: Lock BOTH the tracked source directory (`orig_sid`)
                // AND the routed target directory (`dest`, e.g. `fork1`) in
                // deterministic lexicographic order so a concurrent Berth launch
                // operating directly on `fork1` cannot race validation vs write!
                let mut dest = self.apply_active_fork_to_dest(dest);
                let lock_target = self.lock_target_for_rel_and_dest(rel_path, &dest);
                let dest_lock_target = self.lock_target_for_dest(&dest);
                let mut _locks = acquire_ordered_host_session_locks(
                    &self.state_dir,
                    &self.agent_id,
                    &[lock_target, dest_lock_target],
                )?;

                // R4 P1-01 / P1-02 / P1-04: Protect existing native Grok metadata from
                // overwrite in ALL three cases:
                // 1. Tracked `summary.json` whose on-disk identity diverged (external
                //    native Grok edit): fork coherently migrating verified tracked siblings!
                // 2. Untracked `summary.json` colliding with an existing file inside an
                //    already-owned Grok session: fork migrating verified tracked siblings!
                // 3. Brand-new guest Grok session colliding with an existing host dir:
                //    reserve session-scoped fork dir (no unrelated host file copies)!
                type PendingGrokFork = (Vec<String>, String, String, Vec<(String, Vec<u8>)>);
                let mut pending_grok_fork: Option<PendingGrokFork> = None;
                let mut create_exclusively = false;
                if self.agent_id == "grok" {
                    if let Some(tracked) = self.artifacts.get(rel_path) {
                        let live_id = capture_file_identity(&tracked.host_path).ok();
                        let host_intact = tracked.host_identity.is_some()
                            && live_id.as_ref() == tracked.host_identity.as_ref();
                        if !host_intact {
                            let prev_sid = tracked.host_session_id.clone();
                            let (fork_rel_dirs, fork_sid, migrated) = self.prepare_grok_fork_dir(
                                &tracked.anchor_dir,
                                &tracked.rel_dirs,
                                &dest.orig_session_id,
                                &dest.filename,
                                true,
                                &mut _locks,
                            )?;
                            self.pending_grok_fork_map.insert(
                                dest.orig_session_id.clone(),
                                (fork_rel_dirs.clone(), fork_sid.clone()),
                            );
                            let mut full = tracked.anchor_dir.clone();
                            for seg in &fork_rel_dirs {
                                full.push(seg);
                            }
                            full.push(&dest.filename);
                            dest.anchor_dir = tracked.anchor_dir.clone();
                            dest.rel_dirs = fork_rel_dirs.clone();
                            dest.full_path = full;
                            dest.session_id = fork_sid.clone();
                            dest.forked_session = true;
                            create_exclusively = true;
                            pending_grok_fork = Some((fork_rel_dirs, fork_sid, prev_sid, migrated));
                        }
                    } else {
                        // R5 P1-02 / R9 P1-03: Even when `dest.forked_session` is already
                        // true (or an earlier transcript in this same original directory
                        // already created a verified pending file that failed only dir-sync),
                        // treat the directory as owned by THIS launch so `summary.json`
                        // never misclassifies our own pending transcript as foreign and
                        // splits one session across two directories!
                        let prev_sid = dest.session_id.clone();
                        let session_owned = dest.forked_session
                            || self.has_materialized_artifact_for_sid(&dest.orig_session_id)
                            || self.has_materialized_artifact_for_sid(&prev_sid)
                            || self.has_verified_pending_create_in_dir(
                                &dest.anchor_dir,
                                &dest.rel_dirs,
                            );
                        let needs_fork = if session_owned {
                            dest.full_path.exists()
                        } else {
                            grok_host_dir_has_existing_session(&dest.anchor_dir, &dest.rel_dirs)
                        };
                        create_exclusively = true;
                        if needs_fork {
                            let (fork_rel_dirs, fork_sid, migrated) = self.prepare_grok_fork_dir(
                                &dest.anchor_dir,
                                &dest.rel_dirs,
                                &dest.orig_session_id,
                                &dest.filename,
                                session_owned,
                                &mut _locks,
                            )?;
                            self.pending_grok_fork_map.insert(
                                dest.orig_session_id.clone(),
                                (fork_rel_dirs.clone(), fork_sid.clone()),
                            );
                            let mut full = dest.anchor_dir.clone();
                            for seg in &fork_rel_dirs {
                                full.push(seg);
                            }
                            full.push(&dest.filename);
                            dest.rel_dirs = fork_rel_dirs.clone();
                            dest.full_path = full;
                            dest.session_id = fork_sid.clone();
                            dest.forked_session = true;
                            pending_grok_fork = Some((fork_rel_dirs, fork_sid, prev_sid, migrated));
                        }
                    }
                }
                // R6 P1-01 / P1-02 / R7 P1-01: If metadata is promoting a reserved
                // pending Grok fork (e.g. `chat_history.jsonl` failed dir-sync and
                // an intervening `updates.jsonl` append committed on `orig_sid`),
                // verify BOTH `dest.full_path` (`fork1/summary.json` itself, even
                // when `summary.json` was already tracked on `orig_sid`!) AND all
                // other tracked companions BEFORE writing `summary.json`. NEVER
                // overwrite an independent native edit inside `fork1`!
                if self.agent_id == "grok"
                    && pending_grok_fork.is_none()
                    && dest.forked_session
                    && self
                        .pending_grok_fork_map
                        .contains_key(&dest.orig_session_id)
                {
                    let prev_sid = self
                        .resolve_active_fork_sid(&dest.orig_session_id)
                        .to_string();
                    let prev_migrated = self.previously_migrated_for_fork(&dest.rel_dirs);
                    // R7 P1-01: Check whether `dest.full_path` (`fork1/summary.json`)
                    // already exists on disk. Only allow replacing it if it
                    // cryptographically matches our own previously migrated snapshot;
                    // otherwise treat as a native conflict in `fork1` and preserve
                    // `fork1` completely untouched!
                    let self_native_conflict = match capture_file_identity(&dest.full_path) {
                        Ok(dst_id) => !prev_migrated.iter().any(|(name, prev)| {
                            name == &dest.filename
                                && dst_id.len == prev.len() as u64
                                && dst_id.full_sha256 == sha256_bytes_hex(prev)
                        }),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            create_exclusively = true;
                            false
                        }
                        Err(e) => {
                            return Err(VmError::SessionSync(format!(
                                "inspect pending fork metadata '{}': {e}",
                                dest.full_path.display()
                            )));
                        }
                    };
                    let refresh_outcome = if self_native_conflict {
                        GrokRefreshOutcome::NativeConflictInFork
                    } else {
                        self.refresh_grok_companions_into_fork_dir(
                            &dest.anchor_dir,
                            &dest.rel_dirs,
                            &dest.orig_session_id,
                            &prev_sid,
                            &dest.filename,
                            &dest.session_id,
                            &prev_migrated,
                        )?
                    };
                    match refresh_outcome {
                        GrokRefreshOutcome::Refreshed(refreshed) => {
                            pending_grok_fork = Some((
                                dest.rel_dirs.clone(),
                                dest.session_id.clone(),
                                prev_sid,
                                refreshed,
                            ));
                        }
                        GrokRefreshOutcome::NativeConflictInFork => {
                            let host_group = dest.rel_dirs.first().cloned().ok_or_else(|| {
                                VmError::SessionSync(
                                    "Grok metadata fork missing host group directory".into(),
                                )
                            })?;
                            let (fork_rel_dirs, fork_sid, migrated) = self.prepare_grok_fork_dir(
                                &dest.anchor_dir,
                                &[host_group, prev_sid.clone()],
                                &dest.orig_session_id,
                                &dest.filename,
                                true,
                                &mut _locks,
                            )?;
                            self.pending_grok_fork_map.insert(
                                dest.orig_session_id.clone(),
                                (fork_rel_dirs.clone(), fork_sid.clone()),
                            );
                            let mut full = dest.anchor_dir.clone();
                            for seg in &fork_rel_dirs {
                                full.push(seg);
                            }
                            full.push(&dest.filename);
                            dest.rel_dirs = fork_rel_dirs.clone();
                            dest.full_path = full;
                            dest.session_id = fork_sid.clone();
                            dest.forked_session = true;
                            create_exclusively = true;
                            pending_grok_fork = Some((fork_rel_dirs, fork_sid, prev_sid, migrated));
                        }
                    }
                }
                let mut host_bytes = rewrite_single_json_doc_to_host(
                    raw_bytes,
                    &self.store_spec,
                    &self.host_workspace_norm,
                )?;
                if self.agent_id == "grok" && dest.forked_session {
                    host_bytes = rewrite_grok_summary_session_id(&host_bytes, &dest.session_id);
                }
                let rel_refs: Vec<&str> = dest.rel_dirs.iter().map(String::as_str).collect();
                let written = write_regular_file_under_anchor(
                    &dest.anchor_dir,
                    &rel_refs,
                    &dest.filename,
                    &host_bytes,
                    create_exclusively,
                )
                .map_err(|e| VmError::SessionSync(format!("write metadata '{rel_path}': {e}")))?;
                if let Some((fork_rel_dirs, fork_sid, prev_sid, migrated)) = pending_grok_fork {
                    self.commit_grok_fork_routing(
                        &dest.orig_session_id,
                        &prev_sid,
                        &dest.anchor_dir,
                        &fork_rel_dirs,
                        &fork_sid,
                        &migrated,
                    );
                }
                let id = capture_file_identity(&written).ok();
                let entry = self
                    .artifacts
                    .entry(rel_path.to_string())
                    .or_insert_with(|| TrackedArtifact {
                        mode: ArtifactMode::GuestCreated,
                        anchor_dir: dest.anchor_dir.clone(),
                        rel_dirs: dest.rel_dirs.clone(),
                        filename: dest.filename.clone(),
                        host_path: written.clone(),
                        guest_committed: end_offset,
                        host_committed: host_bytes.len() as u64,
                        host_identity: id.clone(),
                        shadow_path: None,
                        fallback_header_bytes: Vec::new(),
                        last_acked_gen_off: Some((generation, end_offset)),
                        codex_indexed: false,
                        rewritten_session_id: None,
                        host_session_id: dest.session_id.clone(),
                    });
                entry.anchor_dir = dest.anchor_dir;
                entry.rel_dirs = dest.rel_dirs;
                entry.filename = dest.filename;
                entry.host_path = written.clone();
                entry.guest_committed = end_offset;
                entry.host_committed = host_bytes.len() as u64;
                entry.host_identity = id;
                entry.last_acked_gen_off = Some((generation, end_offset));
                entry.host_session_id = dest.session_id.clone();
                self.committed_host_paths.insert(written.clone());
                self.committed_session_ids.insert(dest.session_id);
                return Ok(ProjectionApplyOutcome::Ack {
                    generation,
                    offset: end_offset,
                    durable: true,
                    host_path: Some(written),
                });
            }
            SyncArtifactKind::Attachment => {
                // Bounded attachment blob (Claude `tool-results/*`):
                // - MUST be a complete snapshot (`start_offset == 0`) so partial tail
                //   batches can NEVER replace a full managed attachment.
                // - Acquire the per-artifact lock for the actual target path, verify
                //   complete length + SHA-256 on EVERY delivery (including retries),
                //   atomically replace managed content when extended (`A` -> `AB`) or
                //   missing, preserve external conflicts separately, and NEVER
                //   acknowledge `durable: true` on write or dir-sync failure!
                if start_offset != 0 {
                    return Err(VmError::SessionSync(format!(
                        "attachment '{rel_path}' requires complete snapshot (start_offset=0), got start_offset={start_offset}"
                    )));
                }
                let dest = self.apply_active_fork_to_dest(dest);
                let lock_path = self.lock_target_for_rel_and_dest(rel_path, &dest);
                let _lock = acquire_host_session_lock(&self.state_dir, &self.agent_id, &lock_path)?;
                let incoming_len = raw_bytes.len() as u64;
                let incoming_sha = sha256_bytes_hex(raw_bytes);
                let retry_key = make_create_retry_key(generation, start_offset, raw_bytes);

                // 1. Resume a prior attachment write/replace whose file bytes landed
                //    intact on disk but whose parent-dir fsync failed, ONLY if the
                //    pending record still matches the effective (post-fork) target dir!
                let expected_rel_dirs = self
                    .artifacts
                    .get(rel_path)
                    .map(|a| a.rel_dirs.clone())
                    .unwrap_or_else(|| dest.rel_dirs.clone());
                if self
                    .pending_create_sync
                    .get(rel_path)
                    .is_some_and(|p| p.rel_dirs != expected_rel_dirs)
                {
                    self.pending_create_sync.remove(rel_path);
                }
                let pending_rel_dirs = self
                    .pending_create_sync
                    .get(rel_path)
                    .map(|p| p.rel_dirs.clone())
                    .unwrap_or(expected_rel_dirs);
                if let Some((actual_name, resumed_path, committed)) = self
                    .try_resume_pending_create_sync(
                        rel_path,
                        &dest.anchor_dir,
                        &pending_rel_dirs,
                        &retry_key,
                    )?
                {
                    let id = capture_file_identity(&resumed_path).ok();
                    let entry = self
                        .artifacts
                        .entry(rel_path.to_string())
                        .or_insert_with(|| TrackedArtifact {
                            mode: ArtifactMode::GuestCreated,
                            anchor_dir: dest.anchor_dir.clone(),
                            rel_dirs: pending_rel_dirs.clone(),
                            filename: actual_name.clone(),
                            host_path: resumed_path.clone(),
                            guest_committed: end_offset,
                            host_committed: committed.len() as u64,
                            host_identity: id.clone(),
                            shadow_path: None,
                            fallback_header_bytes: Vec::new(),
                            last_acked_gen_off: Some((generation, end_offset)),
                            codex_indexed: false,
                            rewritten_session_id: None,
                            host_session_id: dest.session_id.clone(),
                        });
                    entry.rel_dirs = pending_rel_dirs;
                    entry.filename = actual_name;
                    entry.host_path = resumed_path.clone();
                    entry.guest_committed = end_offset;
                    entry.host_committed = committed.len() as u64;
                    entry.host_identity = id;
                    entry.last_acked_gen_off = Some((generation, end_offset));
                    self.committed_host_paths.insert(resumed_path.clone());
                    return Ok(ProjectionApplyOutcome::Ack {
                        generation,
                        offset: end_offset,
                        durable: true,
                        host_path: Some(resumed_path),
                    });
                }

                // 2. If this launch already manages this attachment, verify current
                //    on-disk state under lock: ONLY treat `ErrorKind::NotFound` as
                //    missing (propagate all other inspection errors fail-closed!),
                //    use exclusive creation when recreating missing files, atomically
                //    replace ONLY when our managed identity is intact, and fork on
                //    external conflict.
                if let Some(mut existing) = self.artifacts.remove(rel_path) {
                    let rel_refs: Vec<&str> =
                        existing.rel_dirs.iter().map(String::as_str).collect();
                    let live_id = match capture_file_identity(&existing.host_path) {
                        Ok(id) => Some(id),
                        Err(ioe) if ioe.kind() == std::io::ErrorKind::NotFound => None,
                        Err(ioe) => {
                            self.artifacts.insert(rel_path.to_string(), existing);
                            return Err(VmError::SessionSync(format!(
                                "inspect attachment '{rel_path}' before update: {ioe}"
                            )));
                        }
                    };
                    if live_id
                        .as_ref()
                        .is_some_and(|id| id.len == incoming_len && id.full_sha256 == incoming_sha)
                    {
                        if let Err(sync_err) = crate::cage_fs::sync_parent_dir_under_anchor(
                            &existing.anchor_dir,
                            &rel_refs,
                        ) {
                            self.artifacts.insert(rel_path.to_string(), existing);
                            return Err(VmError::SessionSync(format!(
                                "sync parent directory for attachment '{rel_path}': {sync_err}"
                            )));
                        }
                        existing.guest_committed = end_offset;
                        existing.host_committed = incoming_len;
                        existing.host_identity = live_id;
                        existing.last_acked_gen_off = Some((generation, end_offset));
                        let path = existing.host_path.clone();
                        self.artifacts.insert(rel_path.to_string(), existing);
                        self.committed_host_paths.insert(path.clone());
                        return Ok(ProjectionApplyOutcome::Ack {
                            generation,
                            offset: end_offset,
                            durable: true,
                            host_path: Some(path),
                        });
                    }

                    // If confirmed NotFound: recreate EXCLUSIVELY (never blind overwrite!)
                    // falling back to a fork if an external writer raced creation.
                    if live_id.is_none() {
                        match self.create_exclusive_or_fork_with_sync_retry(
                            rel_path,
                            &existing.anchor_dir,
                            &existing.rel_dirs,
                            &existing.filename,
                            raw_bytes,
                            &retry_key,
                            true,
                            false,
                            None,
                            "recreate missing attachment",
                        ) {
                            Ok((actual_name, p, _)) => {
                                existing.filename = actual_name;
                                existing.host_path = p.clone();
                                existing.guest_committed = end_offset;
                                existing.host_committed = incoming_len;
                                existing.host_identity = capture_file_identity(&p).ok();
                                existing.last_acked_gen_off = Some((generation, end_offset));
                                self.artifacts.insert(rel_path.to_string(), existing);
                                self.committed_host_paths.insert(p.clone());
                                return Ok(ProjectionApplyOutcome::Ack {
                                    generation,
                                    offset: end_offset,
                                    durable: true,
                                    host_path: Some(p),
                                });
                            }
                            Err(err) => {
                                self.artifacts.insert(rel_path.to_string(), existing);
                                return Err(err);
                            }
                        }
                    }

                    let managed_intact = existing.host_identity.is_some()
                        && live_id.as_ref() == existing.host_identity.as_ref();
                    if managed_intact {
                        match write_regular_file_under_anchor(
                            &existing.anchor_dir,
                            &rel_refs,
                            &existing.filename,
                            raw_bytes,
                            false,
                        ) {
                            Ok(p) => {
                                existing.host_path = p.clone();
                                existing.guest_committed = end_offset;
                                existing.host_committed = incoming_len;
                                existing.host_identity = capture_file_identity(&p).ok();
                                existing.last_acked_gen_off = Some((generation, end_offset));
                                self.artifacts.insert(rel_path.to_string(), existing);
                                self.committed_host_paths.insert(p.clone());
                                return Ok(ProjectionApplyOutcome::Ack {
                                    generation,
                                    offset: end_offset,
                                    durable: true,
                                    host_path: Some(p),
                                });
                            }
                            Err(err) => {
                                if capture_file_identity(&existing.host_path).is_ok_and(|id| {
                                    id.len == incoming_len && id.full_sha256 == incoming_sha
                                }) {
                                    self.pending_create_sync.insert(
                                        rel_path.to_string(),
                                        PendingCreateSync {
                                            rel_dirs: existing.rel_dirs.clone(),
                                            filename: existing.filename.clone(),
                                            host_path: existing.host_path.clone(),
                                            committed_bytes: raw_bytes.to_vec(),
                                            committed_sha256: incoming_sha,
                                            retry_key,
                                            forked_sid: None,
                                            migrated_grok_companions: Vec::new(),
                                        },
                                    );
                                }
                                self.artifacts.insert(rel_path.to_string(), existing);
                                return Err(VmError::SessionSync(format!(
                                    "atomically replace attachment '{rel_path}': {err}"
                                )));
                            }
                        }
                    }

                    // Independent external conflict on tracked attachment -> preserve
                    // both files by writing the updated attachment to a sibling fork!
                    let fork_name = make_conflict_fork_filename(&existing.filename);
                    let fork_res = self.create_exclusive_or_fork_with_sync_retry(
                        rel_path,
                        &existing.anchor_dir,
                        &existing.rel_dirs,
                        &fork_name,
                        raw_bytes,
                        &retry_key,
                        true,
                        false,
                        None,
                        "write attachment conflict fork",
                    );
                    match fork_res {
                        Ok((actual_name, fork_path, _)) => {
                            existing.filename = actual_name;
                            existing.host_path = fork_path.clone();
                            existing.guest_committed = end_offset;
                            existing.host_committed = incoming_len;
                            existing.host_identity = capture_file_identity(&fork_path).ok();
                            existing.last_acked_gen_off = Some((generation, end_offset));
                            self.artifacts.insert(rel_path.to_string(), existing);
                            self.committed_host_paths.insert(fork_path.clone());
                            return Ok(ProjectionApplyOutcome::Ack {
                                generation,
                                offset: end_offset,
                                durable: true,
                                host_path: Some(fork_path),
                            });
                        }
                        Err(err) => {
                            self.artifacts.insert(rel_path.to_string(), existing);
                            return Err(err);
                        }
                    }
                }

                // 3. First write of this attachment in this launch: create exclusively.
                let rel_refs: Vec<&str> = dest.rel_dirs.iter().map(String::as_str).collect();
                let (actual_name, written) = match write_regular_file_under_anchor(
                    &dest.anchor_dir,
                    &rel_refs,
                    &dest.filename,
                    raw_bytes,
                    true,
                ) {
                    Ok(p) => (dest.filename.clone(), p),
                    Err(err) if is_already_exists_error(&err) => {
                        let existing_id =
                            capture_file_identity(&dest.full_path).map_err(|ioe| {
                                VmError::SessionSync(format!(
                                    "verify existing attachment '{rel_path}': {ioe}"
                                ))
                            })?;
                        if existing_id.len == incoming_len
                            && existing_id.full_sha256 == incoming_sha
                        {
                            crate::cage_fs::sync_parent_dir_under_anchor(
                                &dest.anchor_dir,
                                &rel_refs,
                            )
                            .map_err(|sync_err| {
                                VmError::SessionSync(format!(
                                    "sync parent directory for existing attachment '{rel_path}': {sync_err}"
                                ))
                            })?;
                            (dest.filename.clone(), dest.full_path.clone())
                        } else {
                            // Independent pre-existing file with DIFFERENT bytes:
                            // preserve it untouched and persist incoming bytes to a
                            // conflict fork rather than silently dropping data!
                            let fork_name = make_conflict_fork_filename(&dest.filename);
                            let (actual, fork_path, _) = self
                                .create_exclusive_or_fork_with_sync_retry(
                                    rel_path,
                                    &dest.anchor_dir,
                                    &dest.rel_dirs,
                                    &fork_name,
                                    raw_bytes,
                                    &retry_key,
                                    true,
                                    false,
                                    None,
                                    "write conflicting attachment fork",
                                )?;
                            (actual, fork_path)
                        }
                    }
                    Err(err) => {
                        if capture_file_identity(&dest.full_path).is_ok_and(|id| {
                            id.len == incoming_len && id.full_sha256 == incoming_sha
                        }) {
                            self.pending_create_sync.insert(
                                rel_path.to_string(),
                                PendingCreateSync {
                                    rel_dirs: dest.rel_dirs.clone(),
                                    filename: dest.filename.clone(),
                                    host_path: dest.full_path.clone(),
                                    committed_bytes: raw_bytes.to_vec(),
                                    committed_sha256: incoming_sha,
                                    retry_key,
                                    forked_sid: None,
                                    migrated_grok_companions: Vec::new(),
                                },
                            );
                        }
                        return Err(VmError::SessionSync(format!(
                            "write attachment '{rel_path}': {err}"
                        )));
                    }
                };
                let id = capture_file_identity(&written).ok();
                self.artifacts.insert(
                    rel_path.to_string(),
                    TrackedArtifact {
                        mode: ArtifactMode::GuestCreated,
                        anchor_dir: dest.anchor_dir,
                        rel_dirs: dest.rel_dirs,
                        filename: actual_name,
                        host_path: written.clone(),
                        guest_committed: end_offset,
                        host_committed: incoming_len,
                        host_identity: id,
                        shadow_path: None,
                        fallback_header_bytes: Vec::new(),
                        last_acked_gen_off: Some((generation, end_offset)),
                        codex_indexed: false,
                        rewritten_session_id: None,
                        host_session_id: dest.session_id,
                    },
                );
                self.committed_host_paths.insert(written.clone());
                return Ok(ProjectionApplyOutcome::Ack {
                    generation,
                    offset: end_offset,
                    durable: true,
                    host_path: Some(written),
                });
            }
            SyncArtifactKind::Transcript => {}
            SyncArtifactKind::Database | SyncArtifactKind::Tombstone => unreachable!(),
        }

        // JSONL transcript write-back.
        // Defense-in-depth lost-ACK recovery: if a tracked artifact already durably
        // committed up to `guest_committed` and a retry arrives covering
        // `[start_offset..end_offset]` with `start_offset < guest_committed`:
        // - If `end_offset <= guest_committed` (stale full retry): idempotently re-ACK.
        // - If `start_offset > 0 && end_offset > guest_committed` (partial overlap where
        //   the guest re-read from an older offset after a newer append): slice off the
        //   already-committed prefix and apply ONLY the non-overlapping tail!
        let (effective_start, effective_raw) = if let Some(existing) = self.artifacts.get(rel_path)
        {
            if start_offset < existing.guest_committed {
                if end_offset <= existing.guest_committed
                    && (start_offset > 0
                        || existing
                            .last_acked_gen_off
                            .is_some_and(|(g, _)| g == generation))
                {
                    return Ok(ProjectionApplyOutcome::Ack {
                        generation,
                        offset: end_offset,
                        durable: true,
                        host_path: Some(existing.host_path.clone()),
                    });
                }
                if start_offset > 0 && end_offset > existing.guest_committed {
                    let skip = (existing.guest_committed - start_offset) as usize;
                    if skip <= raw_bytes.len() {
                        (existing.guest_committed, &raw_bytes[skip..])
                    } else {
                        (start_offset, raw_bytes)
                    }
                } else {
                    (start_offset, raw_bytes)
                }
            } else {
                (start_offset, raw_bytes)
            }
        } else {
            (start_offset, raw_bytes)
        };

        let is_new_codex_rollout = self.agent_id == "codex"
            && self
                .artifacts
                .get(rel_path)
                .is_none_or(|a| matches!(a.mode, ArtifactMode::PendingHostCreate));
        let codex_provider_rewrite =
            is_new_codex_rollout.then_some(self.codex_native_provider.as_str());
        let mut host_delta = transform_jsonl_bytes(
            effective_raw,
            &self.store_spec,
            "/workspace",
            &self.host_workspace_norm,
            codex_provider_rewrite,
        );

        // R8 P1-01: Acquire per-artifact (or per-Grok-session) advisory locks in
        // deterministic lexicographic order for BOTH the tracked/pending target
        // AND the routed destination (`dest`) so concurrent launches targeting a
        // pending fork directory serialize cleanly!
        let dest = self.apply_active_fork_to_dest(dest);
        let lock_target = self.lock_target_for_rel_and_dest(rel_path, &dest);
        let dest_lock_target = self.lock_target_for_dest(&dest);
        let mut _locks = acquire_ordered_host_session_locks(
            &self.state_dir,
            &self.agent_id,
            &[lock_target, dest_lock_target],
        )?;

        // Branch 1: Already-tracked artifact (projected from host or created earlier this launch).
        if let Some(mut existing) = self.artifacts.remove(rel_path) {
            if self.agent_id == "claude"
                && let Some(ref target_sid) = existing.rewritten_session_id
                && !host_delta.is_empty()
            {
                host_delta = rewrite_claude_session_id_only(&host_delta, target_sid);
            }
            let res = self.commit_existing_transcript(
                rel_path,
                &mut existing,
                generation,
                effective_start,
                end_offset,
                &host_delta,
                &dest,
                &mut _locks,
            );
            let final_path = existing.host_path.clone();
            let final_sid = existing.host_session_id.clone();
            let sid_for_codex = if self.agent_id == "codex" {
                extract_codex_sid_from_rollout_filename(&existing.filename)
            } else {
                final_sid.clone()
            };
            let should_index_codex = self.agent_id == "codex" && !existing.codex_indexed;
            let wrote_host = matches!(res, Ok(true));
            if wrote_host
                && should_index_codex
                && try_index_new_codex_host_rollout(
                    &self.provider_home_dir,
                    &sid_for_codex,
                    &final_path,
                    &self.host_workspace,
                )
            {
                existing.codex_indexed = true;
            }
            self.artifacts.insert(rel_path.to_string(), existing);
            let wrote = res?;
            if wrote {
                self.committed_host_paths.insert(final_path.clone());
                if !final_sid.is_empty() {
                    self.committed_session_ids.insert(final_sid);
                }
            }
            return Ok(ProjectionApplyOutcome::Ack {
                generation,
                offset: end_offset,
                durable: true,
                host_path: wrote.then_some(final_path),
            });
        }

        // Branch 2: Brand-new guest-created transcript!
        if effective_start != 0 {
            return Err(VmError::SessionSync(format!(
                "brand-new guest transcript '{rel_path}' started at non-zero offset {effective_start}"
            )));
        }
        if host_delta.len() as u64 > MAX_HOST_TRANSCRIPT_BYTES {
            return Err(VmError::SessionSync(format!(
                "new guest transcript '{rel_path}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap"
            )));
        }

        let mut dest = self.apply_active_fork_to_dest(dest);
        if self.agent_id == "claude" && dest.forked_session && !host_delta.is_empty() {
            host_delta = rewrite_claude_session_id_only(&host_delta, &dest.session_id);
        }

        // If stripping non-portable records (such as Claude `session-owner`) left
        // no substantive content yet, track the acknowledged guest offset without
        // creating a 0-byte file on the host!
        if host_delta.is_empty() {
            self.artifacts.insert(
                rel_path.to_string(),
                TrackedArtifact {
                    mode: ArtifactMode::PendingHostCreate,
                    anchor_dir: dest.anchor_dir,
                    rel_dirs: dest.rel_dirs,
                    filename: dest.filename,
                    host_path: dest.full_path,
                    guest_committed: end_offset,
                    host_committed: 0,
                    host_identity: None,
                    shadow_path: None,
                    fallback_header_bytes: Vec::new(),
                    last_acked_gen_off: Some((generation, end_offset)),
                    codex_indexed: false,
                    rewritten_session_id: (self.agent_id == "claude" && dest.forked_session)
                        .then(|| dest.session_id.clone()),
                    host_session_id: dest.session_id,
                },
            );
            return Ok(ProjectionApplyOutcome::Ack {
                generation,
                offset: end_offset,
                durable: true,
                host_path: None,
            });
        }

        let retry_key = make_create_retry_key(generation, effective_start, &host_delta);
        let orig_sid = dest.orig_session_id.clone();

        // R4 P1-01 & P1-02 / R8 P2-04: Resume any pending create for this exact
        // batch BEFORE allocating a fresh collision fork. When a brand-new Grok
        // sibling transcript arrives into an existing reserved pending fork,
        // validate ALL companions (including pending primary snapshots!) BEFORE
        // creating the new file so a native conflict in `fork1` NEVER mutates
        // `fork1` with a stray new file!
        let has_matching_pending = self
            .pending_create_sync
            .get(rel_path)
            .is_some_and(|p| p.retry_key == retry_key);
        let mut initial_forked_sid: Option<String> =
            (self.agent_id == "grok" && dest.forked_session).then(|| dest.session_id.clone());
        type GrokPreValidatedPromotion = (String, Vec<(String, Vec<u8>)>);
        let mut pre_validated_grok_promotion: Option<GrokPreValidatedPromotion> = None;
        if self.agent_id == "grok"
            && !has_matching_pending
            && dest.forked_session
            && self.pending_grok_fork_map.contains_key(&orig_sid)
        {
            let prev_sid = self.resolve_active_fork_sid(&orig_sid).to_string();
            let prev_migrated = self.previously_migrated_for_fork(&dest.rel_dirs);
            match self.refresh_grok_companions_into_fork_dir(
                &dest.anchor_dir,
                &dest.rel_dirs,
                &orig_sid,
                &prev_sid,
                &dest.filename,
                &dest.session_id,
                &prev_migrated,
            )? {
                GrokRefreshOutcome::Refreshed(refreshed) => {
                    pre_validated_grok_promotion = Some((prev_sid, refreshed));
                }
                GrokRefreshOutcome::NativeConflictInFork => {
                    let host_group = dest.rel_dirs.first().cloned().ok_or_else(|| {
                        VmError::SessionSync("Grok fork missing host group directory".into())
                    })?;
                    let (fork2_rel_dirs, fork2_sid, migrated2) = self.prepare_grok_fork_dir(
                        &dest.anchor_dir,
                        &[host_group, prev_sid.clone()],
                        &orig_sid,
                        &dest.filename,
                        true,
                        &mut _locks,
                    )?;
                    self.pending_grok_fork_map.insert(
                        orig_sid.clone(),
                        (fork2_rel_dirs.clone(), fork2_sid.clone()),
                    );
                    let mut full = dest.anchor_dir.clone();
                    for seg in &fork2_rel_dirs {
                        full.push(seg);
                    }
                    full.push(&dest.filename);
                    dest.rel_dirs = fork2_rel_dirs;
                    dest.full_path = full;
                    dest.session_id = fork2_sid.clone();
                    dest.forked_session = true;
                    initial_forked_sid = Some(fork2_sid);
                    pre_validated_grok_promotion = Some((prev_sid, migrated2));
                }
            }
        } else if self.agent_id == "grok"
            && !has_matching_pending
            && !dest.forked_session
            && !self.has_materialized_artifact_for_sid(&dest.orig_session_id)
            && !self.has_verified_pending_create_in_dir(&dest.anchor_dir, &dest.rel_dirs)
            && grok_host_dir_has_existing_session(&dest.anchor_dir, &dest.rel_dirs)
        {
            let (fork_rel_dirs, fork_sid, _migrated_companions) = self.prepare_grok_fork_dir(
                &dest.anchor_dir,
                &dest.rel_dirs,
                &dest.orig_session_id,
                &dest.filename,
                false,
                &mut _locks,
            )?;
            self.pending_grok_fork_map
                .insert(orig_sid.clone(), (fork_rel_dirs.clone(), fork_sid.clone()));
            let mut full = dest.anchor_dir.clone();
            for seg in &fork_rel_dirs {
                full.push(seg);
            }
            full.push(&dest.filename);
            dest.rel_dirs = fork_rel_dirs;
            dest.full_path = full;
            dest.session_id = fork_sid.clone();
            dest.forked_session = true;
            initial_forked_sid = Some(fork_sid);
        }

        let (
            mut actual_rel_dirs,
            actual_filename,
            mut written_path,
            committed_bytes,
            mut forked_sid,
        ) = self.create_transcript_exclusive_or_fork(
            rel_path,
            &dest.anchor_dir,
            &dest.rel_dirs,
            &dest.filename,
            &orig_sid,
            &host_delta,
            &retry_key,
            true,
            initial_forked_sid,
            "create native host transcript",
            &mut _locks,
        )?;
        if self.agent_id == "grok"
            && let Some(ref fsid) = forked_sid
            && fsid != &orig_sid
            && self.pending_grok_fork_map.contains_key(&orig_sid)
        {
            if let Some((prev_sid, refreshed)) = pre_validated_grok_promotion {
                self.commit_grok_fork_routing(
                    &orig_sid,
                    &prev_sid,
                    &dest.anchor_dir,
                    &actual_rel_dirs,
                    fsid,
                    &refreshed,
                );
            } else {
                let prev_sid = self.resolve_active_fork_sid(&orig_sid).to_string();
                let prev_migrated = self.previously_migrated_for_fork(&actual_rel_dirs);
                match self.refresh_grok_companions_into_fork_dir(
                    &dest.anchor_dir,
                    &actual_rel_dirs,
                    &orig_sid,
                    &prev_sid,
                    &actual_filename,
                    fsid,
                    &prev_migrated,
                )? {
                    GrokRefreshOutcome::Refreshed(refreshed) => {
                        self.commit_grok_fork_routing(
                            &orig_sid,
                            &prev_sid,
                            &dest.anchor_dir,
                            &actual_rel_dirs,
                            fsid,
                            &refreshed,
                        );
                    }
                    GrokRefreshOutcome::NativeConflictInFork => {
                        let host_group = actual_rel_dirs.first().cloned().ok_or_else(|| {
                            VmError::SessionSync("Grok fork missing host group directory".into())
                        })?;
                        let (fork2_rel_dirs, fork2_sid, migrated2) = self.prepare_grok_fork_dir(
                            &dest.anchor_dir,
                            &[host_group, prev_sid.clone()],
                            &orig_sid,
                            &actual_filename,
                            true,
                            &mut _locks,
                        )?;
                        self.pending_grok_fork_map.insert(
                            orig_sid.clone(),
                            (fork2_rel_dirs.clone(), fork2_sid.clone()),
                        );
                        let fork2_refs: Vec<&str> =
                            fork2_rel_dirs.iter().map(String::as_str).collect();
                        let fork2_path = write_regular_file_under_anchor(
                            &dest.anchor_dir,
                            &fork2_refs,
                            &actual_filename,
                            &committed_bytes,
                            true,
                        )
                        .map_err(|e| {
                            self.record_pending_create_with_grok_companions(
                                rel_path,
                                &dest.anchor_dir,
                                &fork2_rel_dirs,
                                &actual_filename,
                                &committed_bytes,
                                &retry_key,
                                Some(fork2_sid.clone()),
                                migrated2.clone(),
                            );
                            VmError::SessionSync(format!(
                                "write Grok conflict-preserved fork '{rel_path}': {e}"
                            ))
                        })?;
                        self.commit_grok_fork_routing(
                            &orig_sid,
                            &prev_sid,
                            &dest.anchor_dir,
                            &fork2_rel_dirs,
                            &fork2_sid,
                            &migrated2,
                        );
                        actual_rel_dirs = fork2_rel_dirs;
                        written_path = fork2_path;
                        forked_sid = Some(fork2_sid);
                    }
                }
            }
        } else if self.agent_id == "codex"
            && let Some(ref fsid) = forked_sid
        {
            self.record_session_fork_chain(&orig_sid, &orig_sid, fsid);
        }

        let id = capture_file_identity(&written_path).ok();
        let host_session_id = if self.agent_id == "codex" {
            extract_codex_sid_from_rollout_filename(&actual_filename)
        } else {
            forked_sid
                .clone()
                .unwrap_or_else(|| dest.session_id.clone())
        };
        let rewritten_session_id = if self.agent_id == "claude" {
            forked_sid
                .clone()
                .or_else(|| dest.forked_session.then(|| dest.session_id.clone()))
        } else {
            None
        };
        let codex_indexed = if self.agent_id == "codex" {
            try_index_new_codex_host_rollout(
                &self.provider_home_dir,
                &host_session_id,
                &written_path,
                &self.host_workspace,
            )
        } else {
            false
        };

        let shadow_path = self.write_shadow_copy(rel_path, &committed_bytes);
        self.artifacts.insert(
            rel_path.to_string(),
            TrackedArtifact {
                mode: ArtifactMode::GuestCreated,
                anchor_dir: dest.anchor_dir,
                rel_dirs: actual_rel_dirs,
                filename: actual_filename,
                host_path: written_path.clone(),
                guest_committed: end_offset,
                host_committed: committed_bytes.len() as u64,
                host_identity: id,
                shadow_path,
                fallback_header_bytes: extract_first_jsonl_line_bounded(&committed_bytes),
                last_acked_gen_off: Some((generation, end_offset)),
                codex_indexed,
                rewritten_session_id,
                host_session_id: host_session_id.clone(),
            },
        );
        self.committed_host_paths.insert(written_path.clone());
        if !host_session_id.is_empty() {
            self.committed_session_ids.insert(host_session_id);
        }

        Ok(ProjectionApplyOutcome::Ack {
            generation,
            offset: end_offset,
            durable: true,
            host_path: Some(written_path),
        })
    }

    fn try_resume_pending_create_sync(
        &mut self,
        rel_path: &str,
        anchor_dir: &Path,
        rel_dirs: &[String],
        retry_key: &str,
    ) -> Result<Option<(String, PathBuf, Vec<u8>)>, VmError> {
        let Some(pending) = self.pending_create_sync.get(rel_path).cloned() else {
            return Ok(None);
        };
        if pending.retry_key != retry_key {
            self.pending_create_sync.remove(rel_path);
            return Ok(None);
        }
        match capture_file_identity(&pending.host_path) {
            Ok(id)
                if id.len == pending.committed_bytes.len() as u64
                    && id.full_sha256 == pending.committed_sha256 =>
            {
                let rel_refs: Vec<&str> = rel_dirs.iter().map(String::as_str).collect();
                crate::cage_fs::sync_parent_dir_under_anchor(anchor_dir, &rel_refs).map_err(
                    |e| {
                        VmError::SessionSync(format!(
                            "retry parent directory sync for '{rel_path}': {e}"
                        ))
                    },
                )?;
                self.pending_create_sync.remove(rel_path);
                Ok(Some((
                    pending.filename,
                    pending.host_path,
                    pending.committed_bytes,
                )))
            }
            Ok(_) => {
                // Target file exists with genuinely different contents -> stale pending entry.
                self.pending_create_sync.remove(rel_path);
                Ok(None)
            }
            Err(ioe) if ioe.kind() == std::io::ErrorKind::NotFound => {
                self.pending_create_sync.remove(rel_path);
                Ok(None)
            }
            Err(ioe) => {
                // Transient I/O error verifying the pending file: PRESERVE pending state
                // and fail closed so retry never generates a duplicate fork!
                Err(VmError::SessionSync(format!(
                    "verify pending created transcript '{}': {ioe}",
                    pending.host_path.display()
                )))
            }
        }
    }

    /// R9 P1-03 / R10-P1-02: If a Grok session already committed to a DIFFERENT
    /// active fork directory (e.g. a sibling artifact hit a native collision in
    /// `orig_dir` while this transcript was pending dir-sync), discard the
    /// superseded pending entry BEFORE any pending-create recovery (both in
    /// `commit_existing_transcript` and `create_transcript_exclusive_or_fork`)
    /// so retries write cleanly into the active fork directory!
    fn discard_superseded_grok_pending_create(&mut self, rel_path: &str, orig_sid: &str) {
        if self.agent_id == "grok"
            && let Some(active_fork_sid) = self.session_fork_map.get(orig_sid)
            && let Some(pending) = self.pending_create_sync.get(rel_path)
            && pending.rel_dirs.get(1).map(String::as_str) != Some(active_fork_sid.as_str())
        {
            self.pending_create_sync.remove(rel_path);
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn create_transcript_exclusive_or_fork(
        &mut self,
        rel_path: &str,
        anchor_dir: &Path,
        rel_dirs: &[String],
        preferred_filename: &str,
        orig_sid: &str,
        input_bytes: &[u8],
        retry_key: &str,
        allow_collision_fork: bool,
        initial_forked_sid: Option<String>,
        label: &str,
        extra_locks: &mut Vec<File>,
    ) -> Result<(Vec<String>, String, PathBuf, Vec<u8>, Option<String>), VmError> {
        self.discard_superseded_grok_pending_create(rel_path, orig_sid);

        // 1. Check whether a previous attempt for this exact immutable batch wrote
        //    its file (primary or fork) to disk and failed ONLY on parent-dir fsync!
        if let Some(pending) = self.pending_create_sync.get(rel_path).cloned()
            && pending.retry_key == retry_key
            && let Some(resumed) = self.try_resume_pending_create_sync(
                rel_path,
                anchor_dir,
                &pending.rel_dirs,
                retry_key,
            )?
        {
            if self.agent_id == "claude"
                && let Some(ref fsid) = pending.forked_sid
                && pending.rel_dirs.len() == 1
                && fsid != orig_sid
            {
                if let Err(err) = self.migrate_tracked_claude_sidecars_to_fork(
                    orig_sid,
                    orig_sid,
                    fsid,
                    anchor_dir,
                    &pending.rel_dirs[0],
                ) {
                    self.pending_create_sync
                        .insert(rel_path.to_string(), pending);
                    return Err(err);
                }
                self.record_session_fork_chain(orig_sid, orig_sid, fsid);
            } else if self.agent_id == "grok"
                && let Some(ref fsid) = pending.forked_sid
                && fsid != orig_sid
            {
                // R5 P1-01 / R6 P1-02: Refresh tracked Grok siblings ONLY when the
                // destination copy matches our previously migrated snapshot (stale
                // copy). If an independent native process modified the pending fork's
                // companion, NEVER overwrite it — preserve the native edit untouched
                // and materialize a fresh sibling fork cleanly!
                let prev_sid = self.resolve_active_fork_sid(orig_sid).to_string();
                match self.refresh_grok_companions_into_fork_dir(
                    anchor_dir,
                    &pending.rel_dirs,
                    orig_sid,
                    &prev_sid,
                    &pending.filename,
                    fsid,
                    &pending.migrated_grok_companions,
                ) {
                    Ok(GrokRefreshOutcome::Refreshed(refreshed)) => {
                        self.commit_grok_fork_routing(
                            orig_sid,
                            &prev_sid,
                            anchor_dir,
                            &pending.rel_dirs,
                            fsid,
                            &refreshed,
                        );
                    }
                    Ok(GrokRefreshOutcome::NativeConflictInFork) => {
                        let host_group = pending.rel_dirs.first().cloned().ok_or_else(|| {
                            VmError::SessionSync("Grok fork missing host group directory".into())
                        })?;
                        let (fork2_rel_dirs, fork2_sid, migrated2) = self.prepare_grok_fork_dir(
                            anchor_dir,
                            &[host_group, prev_sid.clone()],
                            orig_sid,
                            &pending.filename,
                            true,
                            extra_locks,
                        )?;
                        self.pending_grok_fork_map.insert(
                            orig_sid.to_string(),
                            (fork2_rel_dirs.clone(), fork2_sid.clone()),
                        );
                        let fork2_refs: Vec<&str> =
                            fork2_rel_dirs.iter().map(String::as_str).collect();
                        let fork2_path = match write_regular_file_under_anchor(
                            anchor_dir,
                            &fork2_refs,
                            &pending.filename,
                            &resumed.2,
                            true,
                        ) {
                            Ok(p) => p,
                            Err(fork2_err) => {
                                self.record_pending_create_with_grok_companions(
                                    rel_path,
                                    anchor_dir,
                                    &fork2_rel_dirs,
                                    &pending.filename,
                                    &resumed.2,
                                    retry_key,
                                    Some(fork2_sid),
                                    migrated2,
                                );
                                return Err(VmError::SessionSync(format!(
                                    "{label} grok conflict-preserved fork '{rel_path}': {fork2_err}"
                                )));
                            }
                        };
                        self.commit_grok_fork_routing(
                            orig_sid,
                            &prev_sid,
                            anchor_dir,
                            &fork2_rel_dirs,
                            &fork2_sid,
                            &migrated2,
                        );
                        return Ok((
                            fork2_rel_dirs,
                            resumed.0,
                            fork2_path,
                            resumed.2,
                            Some(fork2_sid),
                        ));
                    }
                    Err(err) => {
                        self.pending_create_sync
                            .insert(rel_path.to_string(), pending);
                        return Err(err);
                    }
                }
            }
            return Ok((
                pending.rel_dirs,
                resumed.0,
                resumed.1,
                resumed.2,
                pending.forked_sid,
            ));
        }

        let rel_refs: Vec<&str> = rel_dirs.iter().map(String::as_str).collect();
        match write_regular_file_under_anchor(
            anchor_dir,
            &rel_refs,
            preferred_filename,
            input_bytes,
            true,
        ) {
            Ok(p) => Ok((
                rel_dirs.to_vec(),
                preferred_filename.to_string(),
                p,
                input_bytes.to_vec(),
                initial_forked_sid,
            )),
            Err(err) if allow_collision_fork && is_already_exists_error(&err) => {
                if self.agent_id == "grok" {
                    // R4 P1-02: If this Grok session ALREADY owns materialized tracked
                    // artifacts (e.g. `updates.jsonl`) and a new sibling (`chat_history.jsonl`)
                    // collides with an external host file, set `force_fresh = true` so
                    // verified tracked siblings are migrated into the new fork directory!
                    let prev_sid = rel_dirs.get(1).map(String::as_str).unwrap_or(orig_sid);
                    let session_already_owned = self.has_materialized_artifact_for_sid(orig_sid)
                        || self.has_materialized_artifact_for_sid(prev_sid)
                        || self.has_verified_pending_create_in_dir(anchor_dir, rel_dirs);
                    let (fork_rel_dirs, fork_sid, migrated) = self.prepare_grok_fork_dir(
                        anchor_dir,
                        rel_dirs,
                        orig_sid,
                        preferred_filename,
                        session_already_owned,
                        extra_locks,
                    )?;
                    self.pending_grok_fork_map.insert(
                        orig_sid.to_string(),
                        (fork_rel_dirs.clone(), fork_sid.clone()),
                    );
                    let fork_refs: Vec<&str> = fork_rel_dirs.iter().map(String::as_str).collect();
                    match write_regular_file_under_anchor(
                        anchor_dir,
                        &fork_refs,
                        preferred_filename,
                        input_bytes,
                        true,
                    ) {
                        Ok(p) => {
                            self.commit_grok_fork_routing(
                                orig_sid,
                                prev_sid,
                                anchor_dir,
                                &fork_rel_dirs,
                                &fork_sid,
                                &migrated,
                            );
                            Ok((
                                fork_rel_dirs,
                                preferred_filename.to_string(),
                                p,
                                input_bytes.to_vec(),
                                Some(fork_sid),
                            ))
                        }
                        Err(fork_err) => {
                            self.record_pending_create_with_grok_companions(
                                rel_path,
                                anchor_dir,
                                &fork_rel_dirs,
                                preferred_filename,
                                input_bytes,
                                retry_key,
                                Some(fork_sid),
                                migrated,
                            );
                            Err(VmError::SessionSync(format!(
                                "{label} grok fork '{rel_path}': {fork_err}"
                            )))
                        }
                    }
                } else {
                    let fork_name = make_conflict_fork_filename(preferred_filename);
                    let (fork_bytes, forked_sid) = if self.agent_id == "codex" {
                        let fork_sid = extract_codex_sid_from_rollout_filename(&fork_name);
                        (
                            rewrite_codex_session_meta_id(input_bytes, &fork_sid),
                            Some(fork_sid),
                        )
                    } else if self.agent_id == "claude" && rel_dirs.len() == 1 {
                        // R4 P2-02: Only primary Claude session transcripts (`<slug>/<sid>.jsonl`)
                        // establish a new session UUID on collision; subagent sidecar collisions
                        // keep the parent session's SID intact!
                        let fork_sid = fork_name.trim_end_matches(".jsonl").to_string();
                        (
                            rewrite_claude_session_id_only(input_bytes, &fork_sid),
                            Some(fork_sid),
                        )
                    } else {
                        (input_bytes.to_vec(), None)
                    };
                    match write_regular_file_under_anchor(
                        anchor_dir,
                        &rel_refs,
                        &fork_name,
                        &fork_bytes,
                        true,
                    ) {
                        Ok(p) => {
                            if self.agent_id == "claude"
                                && let Some(ref fsid) = forked_sid
                                && rel_dirs.len() == 1
                            {
                                if let Err(mig_err) = self.migrate_tracked_claude_sidecars_to_fork(
                                    orig_sid,
                                    orig_sid,
                                    fsid,
                                    anchor_dir,
                                    &rel_dirs[0],
                                ) {
                                    self.record_pending_create_if_written(
                                        rel_path,
                                        anchor_dir,
                                        rel_dirs,
                                        &fork_name,
                                        &fork_bytes,
                                        retry_key,
                                        forked_sid.clone(),
                                    );
                                    return Err(mig_err);
                                }
                                self.record_session_fork_chain(orig_sid, orig_sid, fsid);
                            }
                            Ok((rel_dirs.to_vec(), fork_name, p, fork_bytes, forked_sid))
                        }
                        Err(fork_err) => {
                            self.record_pending_create_if_written(
                                rel_path,
                                anchor_dir,
                                rel_dirs,
                                &fork_name,
                                &fork_bytes,
                                retry_key,
                                forked_sid,
                            );
                            Err(VmError::SessionSync(format!(
                                "{label} fork '{rel_path}': {fork_err}"
                            )))
                        }
                    }
                }
            }
            Err(err) => {
                self.record_pending_create_if_written(
                    rel_path,
                    anchor_dir,
                    rel_dirs,
                    preferred_filename,
                    input_bytes,
                    retry_key,
                    initial_forked_sid,
                );
                Err(VmError::SessionSync(format!("{label} '{rel_path}': {err}")))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_pending_create_if_written(
        &mut self,
        rel_path: &str,
        anchor_dir: &Path,
        rel_dirs: &[String],
        fname: &str,
        bytes: &[u8],
        retry_key: &str,
        forked_sid: Option<String>,
    ) {
        self.record_pending_create_with_grok_companions(
            rel_path,
            anchor_dir,
            rel_dirs,
            fname,
            bytes,
            retry_key,
            forked_sid,
            Vec::new(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_pending_create_with_grok_companions(
        &mut self,
        rel_path: &str,
        anchor_dir: &Path,
        rel_dirs: &[String],
        fname: &str,
        bytes: &[u8],
        retry_key: &str,
        forked_sid: Option<String>,
        migrated_grok_companions: Vec<(String, Vec<u8>)>,
    ) {
        let mut target_dir = anchor_dir.to_path_buf();
        for seg in rel_dirs {
            target_dir.push(seg);
        }
        let full_path = target_dir.join(fname);
        let sha = sha256_bytes_hex(bytes);
        if capture_file_identity(&full_path)
            .is_ok_and(|id| id.len == bytes.len() as u64 && id.full_sha256 == sha)
        {
            self.pending_create_sync.insert(
                rel_path.to_string(),
                PendingCreateSync {
                    rel_dirs: rel_dirs.to_vec(),
                    filename: fname.to_string(),
                    host_path: full_path,
                    committed_bytes: bytes.to_vec(),
                    committed_sha256: sha,
                    retry_key: retry_key.to_string(),
                    forked_sid,
                    migrated_grok_companions,
                },
            );
        }
    }

    /// Redirects any already-tracked Claude sidecar artifacts (`subagents/` and
    /// `tool-results/`) belonging to `orig_sid`/`prev_sid` onto `fork_sid`.
    ///
    /// R4 P1-03: On EVERY call (including retries after partial failure):
    /// - Tracked `.jsonl` subagents are reconstructed STRICTLY from their verified
    ///   committed prefix (never copying externally mutated live bytes!).
    /// - Missing committed sources (`host_committed > 0`) fail closed.
    /// - Existing destination copies in `fork_sid` are ALWAYS verified by exact
    ///   length + SHA-256 against intended bytes and atomically replaced if stale!
    fn migrate_tracked_claude_sidecars_to_fork(
        &mut self,
        orig_sid: &str,
        prev_sid: &str,
        fork_sid: &str,
        anchor_dir: &Path,
        project_slug: &str,
    ) -> Result<(), VmError> {
        if self.agent_id != "claude" || (orig_sid == fork_sid && prev_sid == fork_sid) {
            return Ok(());
        }
        struct MigratedSidecar {
            key: String,
            new_rel_dirs: Vec<String>,
            new_path: PathBuf,
            copied_bytes: Option<Vec<u8>>,
        }
        let mut plan: Vec<MigratedSidecar> = Vec::new();
        let mut recorded_digests: Vec<(PathBuf, (u64, String))> = Vec::new();
        let mig_res: Result<(), VmError> = (|| {
            for (key, artifact) in &self.artifacts {
                if artifact.rel_dirs.len() >= 2
                    && artifact.rel_dirs[0] == project_slug
                    && (artifact.rel_dirs[1] == orig_sid
                        || artifact.rel_dirs[1] == prev_sid
                        || artifact.host_session_id == orig_sid
                        || artifact.host_session_id == prev_sid)
                {
                    let old_path = artifact.host_path.clone();
                    let mut new_rel_dirs = artifact.rel_dirs.clone();
                    new_rel_dirs[1] = fork_sid.to_string();
                    let new_rel_refs: Vec<&str> = new_rel_dirs.iter().map(String::as_str).collect();
                    let mut new_path = anchor_dir.to_path_buf();
                    for seg in &new_rel_dirs {
                        new_path.push(seg);
                    }
                    new_path.push(&artifact.filename);

                    let is_committed_materialized =
                        !matches!(artifact.mode, ArtifactMode::PendingHostCreate)
                            && artifact.host_committed > 0;

                    let mut copied_bytes: Option<Vec<u8>> = None;
                    if old_path != new_path && is_committed_materialized {
                        let intended_bytes = if artifact.filename.ends_with(".jsonl") {
                            let live_id = capture_file_identity(&old_path).ok();
                            let verified_prefix =
                                self.reconstruct_host_prefix_for_fork(artifact, live_id.as_ref())?;
                            rewrite_claude_session_id_only(&verified_prefix, fork_sid)
                        } else {
                            let meta = fs::symlink_metadata(&old_path).map_err(|e| {
                                VmError::SessionSync(format!(
                                    "stat committed Claude sidecar '{}' during fork migration: {e}",
                                    old_path.display()
                                ))
                            })?;
                            if meta.file_type().is_symlink() || !meta.is_file() {
                                return Err(VmError::SessionSync(format!(
                                    "refusing to migrate non-regular Claude sidecar '{}'",
                                    old_path.display()
                                )));
                            }
                            if meta.len() > MAX_HOST_TRANSCRIPT_BYTES {
                                return Err(VmError::SessionSync(format!(
                                    "Claude sidecar '{}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap during fork migration",
                                    old_path.display()
                                )));
                            }
                            let raw = fs::read(&old_path).map_err(|e| {
                                VmError::SessionSync(format!(
                                    "read committed Claude sidecar '{}' during fork migration: {e}",
                                    old_path.display()
                                ))
                            })?;
                            if let Some(ref expected_id) = artifact.host_identity
                                && (raw.len() as u64 != expected_id.len
                                    || sha256_bytes_hex(&raw) != expected_id.full_sha256)
                            {
                                return Err(VmError::SessionSync(format!(
                                    "committed Claude sidecar '{}' diverged on disk before fork migration; refusing stale copy",
                                    old_path.display()
                                )));
                            }
                            raw
                        };

                        let intended_len = intended_bytes.len() as u64;
                        let intended_sha = sha256_bytes_hex(&intended_bytes);
                        match capture_file_identity(&new_path) {
                            Ok(dst_id)
                                if dst_id.len == intended_len
                                    && dst_id.full_sha256 == intended_sha =>
                            {
                                // R10-P2-01: Do NOT claim projection ownership over an
                                // already-existing byte-identical destination file unless
                                // THIS projection already wrote it earlier!
                                crate::cage_fs::sync_parent_dir_under_anchor(
                                    anchor_dir,
                                    &new_rel_refs,
                                )
                                .map_err(|e| {
                                    VmError::SessionSync(format!(
                                        "sync Claude sidecar fork parent dir for '{}': {e}",
                                        artifact.filename
                                    ))
                                })?;
                            }
                            Ok(dst_id) => {
                                // R9 P1-04: ONLY replace a differing destination sidecar
                                // when its on-disk bytes cryptographically match a prior
                                // migration copy written by THIS projection; preserve any
                                // independently created or modified destination untouched!
                                let is_our_stale_copy = self
                                    .migrated_claude_sidecars
                                    .get(&new_path)
                                    .is_some_and(|(prev_len, prev_sha)| {
                                        *prev_len == dst_id.len && *prev_sha == dst_id.full_sha256
                                    });
                                if !is_our_stale_copy {
                                    return Err(VmError::SessionSync(format!(
                                        "destination Claude sidecar '{}' was independently created or modified outside this migration; refusing overwrite",
                                        new_path.display()
                                    )));
                                }
                                if let Err(err) = write_regular_file_under_anchor(
                                    anchor_dir,
                                    &new_rel_refs,
                                    &artifact.filename,
                                    &intended_bytes,
                                    false,
                                ) {
                                    if capture_file_identity(&new_path).is_ok_and(|id| {
                                        id.len == intended_len && id.full_sha256 == intended_sha
                                    }) {
                                        recorded_digests
                                            .push((new_path.clone(), (intended_len, intended_sha)));
                                    }
                                    return Err(VmError::SessionSync(format!(
                                        "replace stale Claude sidecar '{}' in fork '{}': {err}",
                                        artifact.filename, fork_sid
                                    )));
                                }
                                recorded_digests
                                    .push((new_path.clone(), (intended_len, intended_sha)));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                if let Err(err) = write_regular_file_under_anchor(
                                    anchor_dir,
                                    &new_rel_refs,
                                    &artifact.filename,
                                    &intended_bytes,
                                    true,
                                ) {
                                    if capture_file_identity(&new_path).is_ok_and(|id| {
                                        id.len == intended_len && id.full_sha256 == intended_sha
                                    }) {
                                        recorded_digests
                                            .push((new_path.clone(), (intended_len, intended_sha)));
                                    }
                                    return Err(VmError::SessionSync(format!(
                                        "copy Claude sidecar '{}' into fork '{}': {err}",
                                        artifact.filename, fork_sid
                                    )));
                                }
                                recorded_digests
                                    .push((new_path.clone(), (intended_len, intended_sha)));
                            }
                            Err(e) => {
                                return Err(VmError::SessionSync(format!(
                                    "inspect destination Claude sidecar '{}' during fork migration: {e}",
                                    new_path.display()
                                )));
                            }
                        }
                        copied_bytes = Some(intended_bytes);
                    }
                    plan.push(MigratedSidecar {
                        key: key.clone(),
                        new_rel_dirs,
                        new_path,
                        copied_bytes,
                    });
                }
            }
            Ok(())
        })();
        for (path, digest) in recorded_digests {
            self.migrated_claude_sidecars.insert(path, digest);
        }
        mig_res?;

        for item in plan {
            let shadow = item
                .copied_bytes
                .as_ref()
                .filter(|_| item.new_path.extension().and_then(|e| e.to_str()) == Some("jsonl"))
                .and_then(|bytes| self.write_shadow_copy(&item.key, bytes));
            if let Some(artifact) = self.artifacts.get_mut(&item.key) {
                artifact.rel_dirs = item.new_rel_dirs;
                artifact.host_path = item.new_path.clone();
                artifact.host_session_id = fork_sid.to_string();
                artifact.host_identity = capture_file_identity(&item.new_path).ok();
                if let Some(ref bytes) = item.copied_bytes {
                    artifact.host_committed = bytes.len() as u64;
                    if artifact.filename.ends_with(".jsonl") {
                        artifact.shadow_path = shadow;
                        artifact.fallback_header_bytes = extract_first_jsonl_line_bounded(bytes);
                    }
                }
                if artifact.filename.ends_with(".jsonl") {
                    artifact.rewritten_session_id = Some(fork_sid.to_string());
                }
            }
        }
        // Invalidate any pending sidecar sync records pointing at the superseded
        // session directory so a subsequent attachment/subagent retry targets the
        // new fork directory instead of reverting back to the old session!
        self.pending_create_sync.retain(|_, pending| {
            !(pending.rel_dirs.len() >= 2
                && pending.rel_dirs[0] == project_slug
                && (pending.rel_dirs[1] == orig_sid || pending.rel_dirs[1] == prev_sid))
        });
        Ok(())
    }

    fn has_verified_pending_create_in_dir(&self, anchor_dir: &Path, rel_dirs: &[String]) -> bool {
        self.pending_create_sync.values().any(|p| {
            p.rel_dirs == rel_dirs
                && p.host_path.starts_with(anchor_dir)
                && capture_file_identity(&p.host_path).is_ok_and(|id| {
                    id.len == p.committed_bytes.len() as u64 && id.full_sha256 == p.committed_sha256
                })
        })
    }

    #[allow(clippy::type_complexity)]
    fn prepare_grok_fork_dir(
        &self,
        anchor_dir: &Path,
        orig_rel_dirs: &[String],
        orig_sid: &str,
        skip_filename: &str,
        force_fresh: bool,
        extra_locks: &mut Vec<File>,
    ) -> Result<(Vec<String>, String, Vec<(String, Vec<u8>)>), VmError> {
        let host_group = orig_rel_dirs.first().cloned().ok_or_else(|| {
            VmError::SessionSync("Grok artifact missing host group directory".into())
        })?;
        let source_sid = orig_rel_dirs.get(1).map(String::as_str).unwrap_or(orig_sid);

        let reusable_fork = (!force_fresh)
            .then(|| self.session_fork_map.get(orig_sid).cloned())
            .flatten()
            .filter(|existing_fork| {
                !anchor_dir
                    .join(&host_group)
                    .join(existing_fork)
                    .join(skip_filename)
                    .exists()
            });
        let allocated_fresh = reusable_fork.is_none();
        let fork_sid = reusable_fork.unwrap_or_else(|| Uuid::new_v4().to_string());
        let fork_rel_dirs = vec![host_group.clone(), fork_sid.clone()];
        let fork_refs: Vec<&str> = fork_rel_dirs.iter().map(String::as_str).collect();

        let src_dir = anchor_dir.join(&host_group).join(source_sid);
        let fork_dir = anchor_dir.join(&host_group).join(&fork_sid);
        // R9 P1-01: Acquire the destination session advisory lock for any freshly
        // allocated UUID fork BEFORE creating the directory or writing companion
        // files, and keep it held in `extra_locks` through primary write, fork
        // routing commit, and `capture_file_identity` so a concurrent launch can
        // NEVER discover and mutate the fresh fork mid-publication!
        if allocated_fresh {
            extra_locks.push(acquire_host_session_lock(
                &self.state_dir,
                &self.agent_id,
                &fork_dir,
            )?);
        }
        let mut migrated_companions: Vec<(String, Vec<u8>)> = Vec::new();
        if force_fresh {
            for companion in ["updates.jsonl", "chat_history.jsonl", "summary.json"] {
                if companion == skip_filename || fork_dir.join(companion).exists() {
                    continue;
                }
                let tracked_companion = self.artifacts.iter().find(|(_, a)| {
                    a.filename == companion
                        && a.rel_dirs.len() == 2
                        && a.rel_dirs[0] == host_group
                        && (a.host_session_id == orig_sid || a.host_session_id == source_sid)
                });
                // R9 P1-03: Never raw-copy an un-ACKed `pending_create_sync`
                // sibling from `src_dir` into the fresh fork; the guest has not
                // received an ACK for it and will retry it cleanly into the newly
                // committed fork directory!
                let is_unacked_pending_in_src = tracked_companion.is_none()
                    && self
                        .pending_create_sync
                        .values()
                        .any(|p| p.rel_dirs == orig_rel_dirs && p.filename == companion);
                if is_unacked_pending_in_src {
                    continue;
                }
                let out_bytes = if let Some((_k, tracked)) = tracked_companion
                    && companion.ends_with(".jsonl")
                {
                    if matches!(tracked.mode, ArtifactMode::PendingHostCreate)
                        || tracked.host_committed == 0
                    {
                        continue;
                    }
                    // Reconstruct tracked Grok sibling transcripts ONLY from their
                    // verified committed prefix (or shadow copy) so another host
                    // writer's concurrent appends are NEVER copied into our fork!
                    let live_id = capture_file_identity(&tracked.host_path).ok();
                    self.reconstruct_host_prefix_for_fork(tracked, live_id.as_ref())?
                } else {
                    let src = src_dir.join(companion);
                    let meta = match fs::symlink_metadata(&src) {
                        Ok(m) => m,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(VmError::SessionSync(format!(
                                "stat Grok companion '{}' during fork: {e}",
                                src.display()
                            )));
                        }
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                        continue;
                    }
                    if meta.len() > MAX_HOST_TRANSCRIPT_BYTES {
                        return Err(VmError::SessionSync(format!(
                            "Grok companion '{}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap during fork",
                            src.display()
                        )));
                    }
                    let bytes = fs::read(&src).map_err(|e| {
                        VmError::SessionSync(format!(
                            "read Grok companion '{}' during fork: {e}",
                            src.display()
                        ))
                    })?;
                    if companion == "summary.json" {
                        rewrite_grok_summary_session_id(&bytes, &fork_sid)
                    } else {
                        bytes
                    }
                };
                match write_regular_file_under_anchor(
                    anchor_dir, &fork_refs, companion, &out_bytes, true,
                ) {
                    Ok(_) => {}
                    Err(err) if is_already_exists_error(&err) => {}
                    Err(err) => {
                        return Err(VmError::SessionSync(format!(
                            "copy Grok companion '{companion}' into fork '{fork_sid}': {err}"
                        )));
                    }
                }
                migrated_companions.push((companion.to_string(), out_bytes));
            }
        }

        Ok((fork_rel_dirs, fork_sid, migrated_companions))
    }

    /// Collects all previously migrated Grok companion snapshots recorded by
    /// pending create entries targeting `fork_rel_dirs`.
    fn previously_migrated_for_fork(&self, fork_rel_dirs: &[String]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for pending in self.pending_create_sync.values() {
            if pending.rel_dirs == fork_rel_dirs {
                out.extend(pending.migrated_grok_companions.iter().cloned());
            }
        }
        out
    }

    /// Refreshes all tracked Grok companion artifacts (`updates.jsonl`,
    /// `chat_history.jsonl`, `summary.json`) belonging to `orig_sid` / `prev_sid`
    /// into `fork_rel_dirs` from their LIVE verified committed bytes.
    ///
    /// R6 P1-02: Before replacing an existing destination copy in `fork_dir`,
    /// cryptographically verifies that the on-disk destination STILL matches the
    /// exact `previously_migrated` snapshot from Attempt 1. If an independent
    /// native process modified `fork_dir/<companion>` in the meantime, returns
    /// `GrokRefreshOutcome::NativeConflictInFork` WITHOUT overwriting it!
    #[allow(clippy::too_many_arguments)]
    fn refresh_grok_companions_into_fork_dir(
        &self,
        anchor_dir: &Path,
        fork_rel_dirs: &[String],
        orig_sid: &str,
        prev_sid: &str,
        skip_filename: &str,
        fork_sid: &str,
        previously_migrated: &[(String, Vec<u8>)],
    ) -> Result<GrokRefreshOutcome, VmError> {
        let host_group = fork_rel_dirs
            .first()
            .cloned()
            .ok_or_else(|| VmError::SessionSync("Grok fork missing host group directory".into()))?;
        let fork_refs: Vec<&str> = fork_rel_dirs.iter().map(String::as_str).collect();
        let src_dir = anchor_dir.join(&host_group).join(prev_sid);
        let fork_dir = anchor_dir.join(&host_group).join(fork_sid);
        // R7 P2-02: Two-phase validate-then-apply! Inspect and cryptographically
        // validate ALL companion destinations BEFORE writing a single byte to
        // `fork_dir`, so discovering a native conflict on a later companion (e.g.
        // `summary.json`) NEVER leaves an earlier companion (`updates.jsonl`)
        // mutated inside `fork_dir`!
        enum PlannedCompanionOp {
            SyncOnly,
            ReplaceStale,
            CreateExclusive,
        }
        let mut planned: Vec<(&'static str, Vec<u8>, PlannedCompanionOp)> = Vec::new();

        for companion in ["updates.jsonl", "chat_history.jsonl", "summary.json"] {
            if companion == skip_filename {
                continue;
            }
            let tracked_companion = self.artifacts.iter().find(|(_, a)| {
                a.filename == companion
                    && a.rel_dirs.len() == 2
                    && a.rel_dirs[0] == host_group
                    && a.host_session_id != fork_sid
                    && (a.host_session_id == orig_sid || a.host_session_id == prev_sid)
            });
            let dst_path = fork_dir.join(companion);
            let out_bytes = if let Some((_, tracked)) = tracked_companion {
                if matches!(tracked.mode, ArtifactMode::PendingHostCreate)
                    || tracked.host_committed == 0
                {
                    continue;
                }
                if companion.ends_with(".jsonl") {
                    let live_id = capture_file_identity(&tracked.host_path).ok();
                    self.reconstruct_host_prefix_for_fork(tracked, live_id.as_ref())?
                } else {
                    let meta = fs::symlink_metadata(&tracked.host_path).map_err(|e| {
                        VmError::SessionSync(format!(
                            "stat tracked Grok companion '{}' during fork retry: {e}",
                            tracked.host_path.display()
                        ))
                    })?;
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(VmError::SessionSync(format!(
                            "refusing to migrate non-regular Grok companion '{}'",
                            tracked.host_path.display()
                        )));
                    }
                    if meta.len() > MAX_HOST_TRANSCRIPT_BYTES {
                        return Err(VmError::SessionSync(format!(
                            "tracked Grok companion '{}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap",
                            tracked.host_path.display()
                        )));
                    }
                    let raw = fs::read(&tracked.host_path).map_err(|e| {
                        VmError::SessionSync(format!(
                            "read tracked Grok companion '{}' during fork retry: {e}",
                            tracked.host_path.display()
                        ))
                    })?;
                    if let Some(ref expected_id) = tracked.host_identity
                        && (raw.len() as u64 != expected_id.len
                            || sha256_bytes_hex(&raw) != expected_id.full_sha256)
                    {
                        return Err(VmError::SessionSync(format!(
                            "tracked Grok companion '{}' diverged on disk before fork retry; refusing stale copy",
                            tracked.host_path.display()
                        )));
                    }
                    if companion == "summary.json" {
                        rewrite_grok_summary_session_id(&raw, fork_sid)
                    } else {
                        raw
                    }
                }
            } else {
                // R8 P2-03: If an untracked companion (such as `chat_history.jsonl`)
                // already has a pending primary snapshot in `pending_create_sync`
                // targeting `fork_rel_dirs`, cryptographically verify that on-disk
                // `dst_path` STILL matches that exact snapshot! If an independent
                // native process edited `fork1/chat_history.jsonl`, return
                // `NativeConflictInFork` BEFORE mutating ANY file in `fork1`!
                if let Some(pending_primary) = self
                    .pending_create_sync
                    .values()
                    .find(|p| p.rel_dirs == fork_rel_dirs && p.filename == companion)
                {
                    match capture_file_identity(&dst_path) {
                        Ok(dst_id)
                            if dst_id.len == pending_primary.committed_bytes.len() as u64
                                && dst_id.full_sha256 == pending_primary.committed_sha256 => {}
                        Ok(_) => return Ok(GrokRefreshOutcome::NativeConflictInFork),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(VmError::SessionSync(format!(
                                "inspect pending primary Grok companion '{}' during fork retry: {e}",
                                dst_path.display()
                            )));
                        }
                    }
                    continue;
                }
                // Untracked sibling without pending snapshot: preserve any copy
                // already placed in `fork_dir` (never clobber an interleaved
                // native/guest artifact in `fork_dir`), or copy from `src_dir`
                // only if this session already owns artifacts.
                if dst_path.exists()
                    || (!self.has_materialized_artifact_for_sid(orig_sid)
                        && !self.has_materialized_artifact_for_sid(prev_sid))
                {
                    continue;
                }
                let src = src_dir.join(companion);
                let meta = match fs::symlink_metadata(&src) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(VmError::SessionSync(format!(
                            "stat Grok companion '{}' during fork retry: {e}",
                            src.display()
                        )));
                    }
                };
                if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                if meta.len() > MAX_HOST_TRANSCRIPT_BYTES {
                    return Err(VmError::SessionSync(format!(
                        "Grok companion '{}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap during fork retry",
                        src.display()
                    )));
                }
                let bytes = fs::read(&src).map_err(|e| {
                    VmError::SessionSync(format!(
                        "read Grok companion '{}' during fork retry: {e}",
                        src.display()
                    ))
                })?;
                if companion == "summary.json" {
                    rewrite_grok_summary_session_id(&bytes, fork_sid)
                } else {
                    bytes
                }
            };

            let intended_sha = sha256_bytes_hex(&out_bytes);
            let op = match capture_file_identity(&dst_path) {
                Ok(dst_id)
                    if dst_id.len == out_bytes.len() as u64
                        && dst_id.full_sha256 == intended_sha =>
                {
                    PlannedCompanionOp::SyncOnly
                }
                Ok(dst_id) => {
                    // R6 P1-02: Only replace an existing destination copy when we can
                    // cryptographically prove it STILL holds our own previously
                    // migrated snapshot! If an independent native process modified or
                    // created `dst_path`, abort BEFORE mutating ANY file in `fork_dir`!
                    let matches_prior_snapshot = previously_migrated.iter().any(|(name, prev)| {
                        name == companion
                            && dst_id.len == prev.len() as u64
                            && dst_id.full_sha256 == sha256_bytes_hex(prev)
                    });
                    if !matches_prior_snapshot {
                        return Ok(GrokRefreshOutcome::NativeConflictInFork);
                    }
                    PlannedCompanionOp::ReplaceStale
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    PlannedCompanionOp::CreateExclusive
                }
                Err(e) => {
                    return Err(VmError::SessionSync(format!(
                        "inspect destination Grok companion '{}' during fork retry: {e}",
                        dst_path.display()
                    )));
                }
            };
            planned.push((companion, out_bytes, op));
        }

        // Phase 2: All destinations validated with zero native conflicts — apply now!
        let mut migrated: Vec<(String, Vec<u8>)> = Vec::with_capacity(planned.len());
        for (companion, out_bytes, op) in planned {
            match op {
                PlannedCompanionOp::SyncOnly => {
                    crate::cage_fs::sync_parent_dir_under_anchor(anchor_dir, &fork_refs).map_err(
                        |e| {
                            VmError::SessionSync(format!(
                                "sync Grok fork parent dir for companion '{companion}': {e}"
                            ))
                        },
                    )?;
                }
                PlannedCompanionOp::ReplaceStale => {
                    write_regular_file_under_anchor(
                        anchor_dir, &fork_refs, companion, &out_bytes, false,
                    )
                    .map_err(|err| {
                        VmError::SessionSync(format!(
                            "refresh stale Grok companion '{companion}' in fork '{fork_sid}': {err}"
                        ))
                    })?;
                }
                PlannedCompanionOp::CreateExclusive => {
                    write_regular_file_under_anchor(
                        anchor_dir, &fork_refs, companion, &out_bytes, true,
                    )
                    .map_err(|err| {
                        VmError::SessionSync(format!(
                            "copy Grok companion '{companion}' into fork '{fork_sid}': {err}"
                        ))
                    })?;
                }
            }
            migrated.push((companion.to_string(), out_bytes));
        }

        Ok(GrokRefreshOutcome::Refreshed(migrated))
    }

    fn commit_grok_fork_routing(
        &mut self,
        orig_sid: &str,
        prev_sid: &str,
        anchor_dir: &Path,
        fork_rel_dirs: &[String],
        fork_sid: &str,
        migrated_companions: &[(String, Vec<u8>)],
    ) {
        self.pending_grok_fork_map.remove(orig_sid);
        self.pending_grok_fork_map.remove(prev_sid);
        self.record_session_fork_chain(orig_sid, prev_sid, fork_sid);
        let mut fork_dir = anchor_dir.to_path_buf();
        for seg in fork_rel_dirs {
            fork_dir.push(seg);
        }
        let matching_keys: Vec<String> = self
            .artifacts
            .iter()
            .filter(|(_, a)| {
                (a.host_session_id == orig_sid || a.host_session_id == prev_sid)
                    && a.rel_dirs.len() == 2
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in matching_keys {
            let fname = self.artifacts.get(&key).map(|a| a.filename.clone());
            let new_shadow = fname.as_deref().and_then(|f| {
                migrated_companions
                    .iter()
                    .find(|(name, _)| name == f)
                    .filter(|(name, _)| name.ends_with(".jsonl"))
                    .and_then(|(_, bytes)| self.write_shadow_copy(&key, bytes))
            });
            if let Some(artifact) = self.artifacts.get_mut(&key) {
                artifact.rel_dirs = fork_rel_dirs.to_vec();
                artifact.host_path = fork_dir.join(&artifact.filename);
                artifact.host_session_id = fork_sid.to_string();
                artifact.host_identity = capture_file_identity(&artifact.host_path).ok();
                if let Some((_, bytes)) = migrated_companions
                    .iter()
                    .find(|(name, _)| name == &artifact.filename)
                {
                    artifact.host_committed = bytes.len() as u64;
                    if artifact.filename.ends_with(".jsonl") {
                        artifact.shadow_path = new_shadow;
                        artifact.fallback_header_bytes = extract_first_jsonl_line_bounded(bytes);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_exclusive_or_fork_with_sync_retry(
        &mut self,
        rel_path: &str,
        anchor_dir: &Path,
        rel_dirs: &[String],
        preferred_filename: &str,
        input_bytes: &[u8],
        retry_key: &str,
        allow_collision_fork: bool,
        allow_codex_fork_rewrite: bool,
        forked_sid: Option<String>,
        label: &str,
    ) -> Result<(String, PathBuf, Vec<u8>), VmError> {
        if let Some(resumed) =
            self.try_resume_pending_create_sync(rel_path, anchor_dir, rel_dirs, retry_key)?
        {
            return Ok(resumed);
        }

        let rel_refs: Vec<&str> = rel_dirs.iter().map(String::as_str).collect();
        match write_regular_file_under_anchor(
            anchor_dir,
            &rel_refs,
            preferred_filename,
            input_bytes,
            true,
        ) {
            Ok(p) => Ok((preferred_filename.to_string(), p, input_bytes.to_vec())),
            Err(err) if allow_collision_fork && is_already_exists_error(&err) => {
                let fork_name = make_conflict_fork_filename(preferred_filename);
                let (fork_bytes, resolved_fork_sid) =
                    if allow_codex_fork_rewrite && self.agent_id == "codex" {
                        let fsid = extract_codex_sid_from_rollout_filename(&fork_name);
                        (
                            rewrite_codex_session_meta_id(input_bytes, &fsid),
                            Some(fsid),
                        )
                    } else {
                        (input_bytes.to_vec(), forked_sid)
                    };
                match write_regular_file_under_anchor(
                    anchor_dir,
                    &rel_refs,
                    &fork_name,
                    &fork_bytes,
                    true,
                ) {
                    Ok(p) => Ok((fork_name, p, fork_bytes)),
                    Err(fork_err) => {
                        self.record_pending_create_if_written(
                            rel_path,
                            anchor_dir,
                            rel_dirs,
                            &fork_name,
                            &fork_bytes,
                            retry_key,
                            resolved_fork_sid,
                        );
                        Err(VmError::SessionSync(format!(
                            "{label} fork '{rel_path}': {fork_err}"
                        )))
                    }
                }
            }
            Err(err) => {
                self.record_pending_create_if_written(
                    rel_path,
                    anchor_dir,
                    rel_dirs,
                    preferred_filename,
                    input_bytes,
                    retry_key,
                    forked_sid,
                );
                Err(VmError::SessionSync(format!("{label} '{rel_path}': {err}")))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_existing_transcript(
        &mut self,
        rel_path: &str,
        existing: &mut TrackedArtifact,
        generation: u64,
        start_offset: u64,
        end_offset: u64,
        host_delta: &[u8],
        _dest: &AuthorizedHostDest,
        extra_locks: &mut Vec<File>,
    ) -> Result<bool, VmError> {
        // If stripping non-portable records (such as Claude `session-owner`) produced
        // an empty host delta on a contiguous append, advance the guest cursor cleanly
        // WITHOUT writing to the host or materializing a lazy compact fork!
        if host_delta.is_empty() && start_offset == existing.guest_committed {
            existing.guest_committed = end_offset;
            existing.last_acked_gen_off = Some((generation, end_offset));
            return Ok(false);
        }

        // R10-P1-02: Discard any superseded Grok pending create BEFORE early
        // pending-create recovery so a deferred `PendingHostCreate` retry cannot
        // resume a stale `orig_dir` file after `summary.json` forked the session!
        self.discard_superseded_grok_pending_create(rel_path, &_dest.orig_session_id);

        // Resolve any matching pending fork/materialization creation BEFORE
        // branching on original-file identity so restoring the original file
        // between a failed parent-dir sync and retry NEVER bypasses the already-
        // created fork to append a duplicate turn onto the original!
        let retry_key = make_create_retry_key(generation, start_offset, host_delta);
        if let Some(pending) = self.pending_create_sync.get(rel_path).cloned()
            && pending.retry_key == retry_key
            && let Some((actual_name, path, committed)) = self.try_resume_pending_create_sync(
                rel_path,
                &existing.anchor_dir,
                &pending.rel_dirs,
                &retry_key,
            )?
        {
            // Perform all fallible sidecar migrations & fork routing BEFORE
            // publishing committed state or `last_acked_gen_off` on `existing`!
            let mut final_rel_dirs = pending.rel_dirs.clone();
            let mut final_path = path.clone();
            let mut final_forked_sid = pending.forked_sid.clone();
            let prev_sid = existing.host_session_id.clone();
            if let Some(ref fsid) = pending.forked_sid {
                if self.agent_id == "claude" && pending.rel_dirs.len() == 1 {
                    if let Err(err) = self.migrate_tracked_claude_sidecars_to_fork(
                        &_dest.orig_session_id,
                        &prev_sid,
                        fsid,
                        &existing.anchor_dir,
                        &pending.rel_dirs[0],
                    ) {
                        self.pending_create_sync
                            .insert(rel_path.to_string(), pending);
                        return Err(err);
                    }
                    self.record_session_fork_chain(&_dest.orig_session_id, &prev_sid, fsid);
                } else if self.agent_id == "grok" {
                    match self.refresh_grok_companions_into_fork_dir(
                        &existing.anchor_dir,
                        &pending.rel_dirs,
                        &_dest.orig_session_id,
                        &prev_sid,
                        &actual_name,
                        fsid,
                        &pending.migrated_grok_companions,
                    ) {
                        Ok(GrokRefreshOutcome::Refreshed(refreshed)) => {
                            self.commit_grok_fork_routing(
                                &_dest.orig_session_id,
                                &prev_sid,
                                &existing.anchor_dir,
                                &pending.rel_dirs,
                                fsid,
                                &refreshed,
                            );
                        }
                        Ok(GrokRefreshOutcome::NativeConflictInFork) => {
                            let host_group =
                                pending.rel_dirs.first().cloned().ok_or_else(|| {
                                    VmError::SessionSync(
                                        "Grok fork missing host group directory".into(),
                                    )
                                })?;
                            let (fork2_rel_dirs, fork2_sid, migrated2) = self
                                .prepare_grok_fork_dir(
                                    &existing.anchor_dir,
                                    &[host_group, prev_sid.clone()],
                                    &_dest.orig_session_id,
                                    &actual_name,
                                    true,
                                    extra_locks,
                                )?;
                            self.pending_grok_fork_map.insert(
                                _dest.orig_session_id.clone(),
                                (fork2_rel_dirs.clone(), fork2_sid.clone()),
                            );
                            let fork2_refs: Vec<&str> =
                                fork2_rel_dirs.iter().map(String::as_str).collect();
                            let fork2_path = match write_regular_file_under_anchor(
                                &existing.anchor_dir,
                                &fork2_refs,
                                &actual_name,
                                &committed,
                                true,
                            ) {
                                Ok(p) => p,
                                Err(fork2_err) => {
                                    self.record_pending_create_with_grok_companions(
                                        rel_path,
                                        &existing.anchor_dir,
                                        &fork2_rel_dirs,
                                        &actual_name,
                                        &committed,
                                        &retry_key,
                                        Some(fork2_sid),
                                        migrated2,
                                    );
                                    return Err(VmError::SessionSync(format!(
                                        "write Grok conflict-preserved fork '{rel_path}': {fork2_err}"
                                    )));
                                }
                            };
                            self.commit_grok_fork_routing(
                                &_dest.orig_session_id,
                                &prev_sid,
                                &existing.anchor_dir,
                                &fork2_rel_dirs,
                                &fork2_sid,
                                &migrated2,
                            );
                            final_rel_dirs = fork2_rel_dirs;
                            final_path = fork2_path;
                            final_forked_sid = Some(fork2_sid);
                        }
                        Err(err) => {
                            self.pending_create_sync
                                .insert(rel_path.to_string(), pending);
                            return Err(err);
                        }
                    }
                } else if self.agent_id == "codex" {
                    self.record_session_fork_chain(&_dest.orig_session_id, &prev_sid, fsid);
                }
            }
            existing.rel_dirs = final_rel_dirs;
            existing.filename = actual_name;
            existing.host_path = final_path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&final_path).ok();
            existing.shadow_path = self.write_shadow_copy(rel_path, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
            if let Some(fsid) = final_forked_sid {
                existing.host_session_id = fsid.clone();
                if self.agent_id == "claude" {
                    existing.rewritten_session_id = Some(fsid);
                }
            } else if self.agent_id == "codex" {
                existing.host_session_id =
                    extract_codex_sid_from_rollout_filename(&existing.filename);
            }
            if matches!(existing.mode, ArtifactMode::PendingHostCreate) {
                existing.mode = ArtifactMode::GuestCreated;
            }
            if let ArtifactMode::LazyCompactFork {
                compact_guest_bytes,
                materialized,
            } = &mut existing.mode
            {
                *materialized = true;
                compact_guest_bytes.clear();
                compact_guest_bytes.shrink_to_fit();
            }
            return Ok(true);
        }

        // Case 0: Brand-new guest transcript whose earlier chunk(s) only contained
        // stripped records (e.g. Claude `session-owner` or blank Grok newline) — now
        // receiving its first substantive turn! Create the native host file cleanly now.
        if matches!(existing.mode, ArtifactMode::PendingHostCreate) {
            if start_offset != existing.guest_committed && start_offset != 0 {
                return Err(VmError::SessionSync(format!(
                    "discontinuous offset on pending guest transcript '{}': expected {} or 0, got {start_offset}",
                    existing.filename, existing.guest_committed
                )));
            }
            if host_delta.len() as u64 > MAX_HOST_TRANSCRIPT_BYTES {
                return Err(VmError::SessionSync(format!(
                    "new guest transcript '{}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap",
                    existing.filename
                )));
            }
            let orig_sid = _dest.orig_session_id.clone();
            let prev_sid = existing.host_session_id.clone();
            let deferred_sid = existing.rewritten_session_id.clone();
            let deferred_claude_sid = (self.agent_id == "claude")
                .then(|| deferred_sid.clone())
                .flatten();

            let normalized_codex_bytes;
            let effective_host_delta = if self.agent_id == "codex"
                && let Some(ref target_codex_sid) = deferred_sid
            {
                // R4 P2-03: Deferred Codex replacement generation starting with
                // whitespace must rewrite `session_meta.payload.id` identically
                // to an immediate truncation fork!
                normalized_codex_bytes =
                    rewrite_codex_session_meta_id(host_delta, target_codex_sid);
                normalized_codex_bytes.as_slice()
            } else {
                host_delta
            };

            let mut target_rel_dirs = existing.rel_dirs.clone();
            let mut initial_forked_sid = deferred_sid.clone();
            let has_matching_pending = self
                .pending_create_sync
                .get(rel_path)
                .is_some_and(|p| p.retry_key == retry_key);
            type DeferredGrokPromotion = (String, Vec<(String, Vec<u8>)>);
            let mut pre_validated_grok_promotion: Option<DeferredGrokPromotion> = None;
            if self.agent_id == "grok" && target_rel_dirs.len() == 2 {
                if let Some(active_fork) = self.session_fork_map.get(&orig_sid).cloned() {
                    target_rel_dirs[1] = active_fork.clone();
                    initial_forked_sid = Some(active_fork);
                } else if let Some((pending_rel_dirs, pending_fork_sid)) =
                    self.pending_grok_fork_map.get(&orig_sid).cloned()
                {
                    target_rel_dirs = pending_rel_dirs;
                    initial_forked_sid = Some(pending_fork_sid.clone());
                    // R9 P1-02: Apply IDENTICAL pending-fork companion validation &
                    // refresh to deferred (`PendingHostCreate`) Grok creation BEFORE
                    // creating the file so an intervening acknowledged turn in
                    // `orig_sid` is migrated and any native edit in `fork1` forks
                    // cleanly to `fork2`!
                    if !has_matching_pending {
                        let active_prev_sid = self.resolve_active_fork_sid(&orig_sid).to_string();
                        let prev_migrated = self.previously_migrated_for_fork(&target_rel_dirs);
                        match self.refresh_grok_companions_into_fork_dir(
                            &existing.anchor_dir,
                            &target_rel_dirs,
                            &orig_sid,
                            &active_prev_sid,
                            &existing.filename,
                            &pending_fork_sid,
                            &prev_migrated,
                        )? {
                            GrokRefreshOutcome::Refreshed(refreshed) => {
                                pre_validated_grok_promotion = Some((active_prev_sid, refreshed));
                            }
                            GrokRefreshOutcome::NativeConflictInFork => {
                                let host_group =
                                    target_rel_dirs.first().cloned().ok_or_else(|| {
                                        VmError::SessionSync(
                                            "Grok fork missing host group directory".into(),
                                        )
                                    })?;
                                let (fork2_rel_dirs, fork2_sid, migrated2) = self
                                    .prepare_grok_fork_dir(
                                        &existing.anchor_dir,
                                        &[host_group, active_prev_sid.clone()],
                                        &orig_sid,
                                        &existing.filename,
                                        true,
                                        extra_locks,
                                    )?;
                                self.pending_grok_fork_map.insert(
                                    orig_sid.clone(),
                                    (fork2_rel_dirs.clone(), fork2_sid.clone()),
                                );
                                target_rel_dirs = fork2_rel_dirs;
                                initial_forked_sid = Some(fork2_sid);
                                pre_validated_grok_promotion = Some((active_prev_sid, migrated2));
                            }
                        }
                    }
                } else if !has_matching_pending
                    && !self.has_materialized_artifact_for_sid(&orig_sid)
                    && !self
                        .has_verified_pending_create_in_dir(&existing.anchor_dir, &target_rel_dirs)
                    && grok_host_dir_has_existing_session(&existing.anchor_dir, &target_rel_dirs)
                {
                    let (fork_rel_dirs, fork_sid, _migrated) = self.prepare_grok_fork_dir(
                        &existing.anchor_dir,
                        &target_rel_dirs,
                        &orig_sid,
                        &existing.filename,
                        false,
                        extra_locks,
                    )?;
                    self.pending_grok_fork_map
                        .insert(orig_sid.clone(), (fork_rel_dirs.clone(), fork_sid.clone()));
                    target_rel_dirs = fork_rel_dirs;
                    initial_forked_sid = Some(fork_sid);
                }
            }

            let (mut actual_rel_dirs, actual_name, mut written_path, committed, mut forked_sid) =
                self.create_transcript_exclusive_or_fork(
                    rel_path,
                    &existing.anchor_dir,
                    &target_rel_dirs,
                    &existing.filename,
                    &orig_sid,
                    effective_host_delta,
                    &retry_key,
                    true,
                    initial_forked_sid,
                    "create native host transcript",
                    extra_locks,
                )?;
            // Run sidecar migrations & fork routing BEFORE mutating `existing.*`
            // so any migration failure retries cleanly instead of publishing ACK state!
            let mut effective_fsid = forked_sid.take().or(deferred_claude_sid);
            if let Some(ref fsid) = effective_fsid.clone() {
                if self.agent_id == "claude" && actual_rel_dirs.len() == 1 && fsid != &orig_sid {
                    if let Err(err) = self.migrate_tracked_claude_sidecars_to_fork(
                        &orig_sid,
                        &prev_sid,
                        fsid,
                        &existing.anchor_dir,
                        &actual_rel_dirs[0],
                    ) {
                        self.record_pending_create_if_written(
                            rel_path,
                            &existing.anchor_dir,
                            &actual_rel_dirs,
                            &actual_name,
                            &committed,
                            &retry_key,
                            Some(fsid.clone()),
                        );
                        return Err(err);
                    }
                    self.record_session_fork_chain(&orig_sid, &prev_sid, fsid);
                } else if self.agent_id == "grok"
                    && fsid != &orig_sid
                    && self.pending_grok_fork_map.contains_key(&orig_sid)
                {
                    if let Some((active_prev_sid, refreshed)) = pre_validated_grok_promotion {
                        self.commit_grok_fork_routing(
                            &orig_sid,
                            &active_prev_sid,
                            &existing.anchor_dir,
                            &actual_rel_dirs,
                            fsid,
                            &refreshed,
                        );
                    } else {
                        let active_prev_sid = self.resolve_active_fork_sid(&orig_sid).to_string();
                        let prev_migrated = self.previously_migrated_for_fork(&actual_rel_dirs);
                        match self.refresh_grok_companions_into_fork_dir(
                            &existing.anchor_dir,
                            &actual_rel_dirs,
                            &orig_sid,
                            &active_prev_sid,
                            &actual_name,
                            fsid,
                            &prev_migrated,
                        )? {
                            GrokRefreshOutcome::Refreshed(refreshed) => {
                                self.commit_grok_fork_routing(
                                    &orig_sid,
                                    &active_prev_sid,
                                    &existing.anchor_dir,
                                    &actual_rel_dirs,
                                    fsid,
                                    &refreshed,
                                );
                            }
                            GrokRefreshOutcome::NativeConflictInFork => {
                                let host_group =
                                    actual_rel_dirs.first().cloned().ok_or_else(|| {
                                        VmError::SessionSync(
                                            "Grok fork missing host group directory".into(),
                                        )
                                    })?;
                                let (fork2_rel_dirs, fork2_sid, migrated2) = self
                                    .prepare_grok_fork_dir(
                                        &existing.anchor_dir,
                                        &[host_group, active_prev_sid.clone()],
                                        &orig_sid,
                                        &actual_name,
                                        true,
                                        extra_locks,
                                    )?;
                                self.pending_grok_fork_map.insert(
                                    orig_sid.clone(),
                                    (fork2_rel_dirs.clone(), fork2_sid.clone()),
                                );
                                let fork2_refs: Vec<&str> =
                                    fork2_rel_dirs.iter().map(String::as_str).collect();
                                let fork2_path = write_regular_file_under_anchor(
                                    &existing.anchor_dir,
                                    &fork2_refs,
                                    &actual_name,
                                    &committed,
                                    true,
                                )
                                .map_err(|e| {
                                    self.record_pending_create_with_grok_companions(
                                        rel_path,
                                        &existing.anchor_dir,
                                        &fork2_rel_dirs,
                                        &actual_name,
                                        &committed,
                                        &retry_key,
                                        Some(fork2_sid.clone()),
                                        migrated2.clone(),
                                    );
                                    VmError::SessionSync(format!(
                                        "write Grok conflict-preserved fork '{rel_path}': {e}"
                                    ))
                                })?;
                                self.commit_grok_fork_routing(
                                    &orig_sid,
                                    &active_prev_sid,
                                    &existing.anchor_dir,
                                    &fork2_rel_dirs,
                                    &fork2_sid,
                                    &migrated2,
                                );
                                actual_rel_dirs = fork2_rel_dirs;
                                written_path = fork2_path;
                                effective_fsid = Some(fork2_sid);
                            }
                        }
                    }
                } else if self.agent_id == "codex" && fsid != &orig_sid {
                    self.record_session_fork_chain(&orig_sid, &prev_sid, fsid);
                }
            }
            existing.mode = ArtifactMode::GuestCreated;
            existing.rel_dirs = actual_rel_dirs;
            existing.filename = actual_name;
            existing.host_path = written_path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&written_path).ok();
            existing.shadow_path = self.write_shadow_copy(rel_path, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
            if let Some(fsid) = effective_fsid {
                existing.host_session_id = fsid.clone();
                if self.agent_id == "claude" {
                    existing.rewritten_session_id = Some(fsid);
                }
            } else if self.agent_id == "codex" {
                existing.host_session_id =
                    extract_codex_sid_from_rollout_filename(&existing.filename);
            }
            return Ok(true);
        }

        // Case 1: Lazy compact fork receiving its very first substantive guest write ->
        // materialize compact prefix + new delta as a brand-new native host session file,
        // leaving the giant original host file 100% untouched!
        if let ArtifactMode::LazyCompactFork {
            compact_guest_bytes,
            materialized,
        } = &mut existing.mode
            && !*materialized
        {
            let mut combined = transform_jsonl_bytes(
                compact_guest_bytes,
                &self.store_spec,
                "/workspace",
                &self.host_workspace_norm,
                None,
            );
            if start_offset == existing.guest_committed {
                combined.extend_from_slice(host_delta);
            } else if start_offset == 0 {
                // Guest replaced the compact fork from offset 0 -> use full new guest bytes.
                combined = host_delta.to_vec();
            } else {
                return Err(VmError::SessionSync(format!(
                    "discontinuous offset on unmaterialized compact fork: expected {} or 0, got {start_offset}",
                    existing.guest_committed
                )));
            }
            let retry_key = make_create_retry_key(generation, start_offset, host_delta);
            let compact_orig_sid = existing.host_session_id.clone();
            let (actual_rel_dirs, fname, path, committed, forked_sid) = self
                .create_transcript_exclusive_or_fork(
                    rel_path,
                    &existing.anchor_dir,
                    &existing.rel_dirs,
                    &existing.filename,
                    &compact_orig_sid,
                    &combined,
                    &retry_key,
                    true,
                    None,
                    "materialize compact fork on host",
                    extra_locks,
                )?;
            if let Some(ref fsid) = forked_sid {
                self.record_session_fork_chain(&_dest.orig_session_id, &compact_orig_sid, fsid);
            }
            existing.rel_dirs = actual_rel_dirs;
            existing.filename = fname;
            existing.host_path = path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&path).ok();
            existing.shadow_path = self.write_shadow_copy(rel_path, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            if let Some(fsid) = forked_sid {
                existing.host_session_id = fsid.clone();
                if self.agent_id == "claude" {
                    existing.rewritten_session_id = Some(fsid);
                }
            }
            *materialized = true;
            compact_guest_bytes.clear();
            compact_guest_bytes.shrink_to_fit();
            return Ok(true);
        }

        // Case 2: Guest truncated or replaced a tracked file (`start_offset == 0` when
        // `guest_committed > 0`). NEVER clobber existing host history — fork cleanly!
        if start_offset == 0 && existing.guest_committed > 0 {
            // P2 #11 & P1-07: If a replacement generation begins with ONLY stripped records
            // (e.g. Claude `session-owner`), defer fork file creation until substantive
            // content arrives AND immediately assign the fork SID so subsequent turns
            // rewrite `sessionId` and migrate sidecars cleanly!
            if host_delta.is_empty() {
                existing.mode = ArtifactMode::PendingHostCreate;
                existing.guest_committed = end_offset;
                existing.last_acked_gen_off = Some((generation, end_offset));
                if self.agent_id != "grok" {
                    let fork_name = make_conflict_fork_filename(&existing.filename);
                    if self.agent_id == "claude" && existing.rel_dirs.len() == 1 {
                        let fsid = fork_name.trim_end_matches(".jsonl").to_string();
                        existing.rewritten_session_id = Some(fsid);
                    } else if self.agent_id == "codex" {
                        let fsid = extract_codex_sid_from_rollout_filename(&fork_name);
                        existing.rewritten_session_id = Some(fsid);
                    }
                    existing.filename = fork_name;
                }
                return Ok(false);
            }
            let orig_sid = _dest.orig_session_id.clone();
            let prev_sid = existing.host_session_id.clone();
            let (fork_rel_dirs, fork_name, fork_bytes, forked_sid, migrated_grok) =
                if self.agent_id == "grok" {
                    let (rel_dirs, fsid, migrated) = self.prepare_grok_fork_dir(
                        &existing.anchor_dir,
                        &existing.rel_dirs,
                        &orig_sid,
                        &existing.filename,
                        true,
                        extra_locks,
                    )?;
                    self.pending_grok_fork_map
                        .insert(orig_sid.clone(), (rel_dirs.clone(), fsid.clone()));
                    (
                        rel_dirs,
                        existing.filename.clone(),
                        host_delta.to_vec(),
                        Some(fsid),
                        migrated,
                    )
                } else {
                    let fork_name = make_conflict_fork_filename(&existing.filename);
                    if self.agent_id == "codex" {
                        let fork_sid = extract_codex_sid_from_rollout_filename(&fork_name);
                        let normalized = transform_jsonl_bytes(
                            host_delta,
                            &self.store_spec,
                            "/workspace",
                            &self.host_workspace_norm,
                            Some(&self.codex_native_provider),
                        );
                        let rewritten = rewrite_codex_session_meta_id(&normalized, &fork_sid);
                        (
                            existing.rel_dirs.clone(),
                            fork_name,
                            rewritten,
                            Some(fork_sid),
                            Vec::new(),
                        )
                    } else if self.agent_id == "claude" && existing.rel_dirs.len() == 1 {
                        let fork_sid = fork_name.trim_end_matches(".jsonl").to_string();
                        let rewritten = rewrite_claude_session_id_only(host_delta, &fork_sid);
                        (
                            existing.rel_dirs.clone(),
                            fork_name,
                            rewritten,
                            Some(fork_sid),
                            Vec::new(),
                        )
                    } else {
                        (
                            existing.rel_dirs.clone(),
                            fork_name,
                            host_delta.to_vec(),
                            None,
                            Vec::new(),
                        )
                    }
                };
            let retry_key = make_create_retry_key(generation, start_offset, host_delta);
            let (actual_name, fork_path, committed) = match self
                .create_exclusive_or_fork_with_sync_retry(
                    rel_path,
                    &existing.anchor_dir,
                    &fork_rel_dirs,
                    &fork_name,
                    &fork_bytes,
                    &retry_key,
                    false,
                    false,
                    forked_sid.clone(),
                    "write truncation fork",
                ) {
                Ok(res) => res,
                Err(err) => {
                    if !migrated_grok.is_empty()
                        && let Some(pending) = self.pending_create_sync.get_mut(rel_path)
                    {
                        pending.migrated_grok_companions = migrated_grok;
                    }
                    return Err(err);
                }
            };
            if self.agent_id == "claude"
                && let Some(ref fsid) = forked_sid
                && fork_rel_dirs.len() == 1
            {
                if let Err(err) = self.migrate_tracked_claude_sidecars_to_fork(
                    &orig_sid,
                    &prev_sid,
                    fsid,
                    &existing.anchor_dir,
                    &fork_rel_dirs[0],
                ) {
                    self.record_pending_create_if_written(
                        rel_path,
                        &existing.anchor_dir,
                        &fork_rel_dirs,
                        &actual_name,
                        &committed,
                        &retry_key,
                        forked_sid.clone(),
                    );
                    return Err(err);
                }
                self.record_session_fork_chain(&orig_sid, &prev_sid, fsid);
            } else if self.agent_id == "grok"
                && let Some(ref fsid) = forked_sid
            {
                self.commit_grok_fork_routing(
                    &orig_sid,
                    &prev_sid,
                    &existing.anchor_dir,
                    &fork_rel_dirs,
                    fsid,
                    &migrated_grok,
                );
            } else if self.agent_id == "codex"
                && let Some(ref fsid) = forked_sid
            {
                self.record_session_fork_chain(&orig_sid, &prev_sid, fsid);
            }
            existing.rel_dirs = fork_rel_dirs;
            existing.filename = actual_name;
            existing.host_path = fork_path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&fork_path).ok();
            existing.shadow_path = self.write_shadow_copy(rel_path, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
            if let Some(fsid) = forked_sid {
                existing.host_session_id = fsid.clone();
                if self.agent_id == "claude" {
                    existing.rewritten_session_id = Some(fsid);
                }
            }
            return Ok(true);
        }

        // Case 3: Contiguous append (`start_offset == existing.guest_committed`).
        if start_offset != existing.guest_committed {
            return Err(VmError::SessionSync(format!(
                "non-contiguous guest delta for '{}': expected offset {}, got {start_offset}",
                existing.filename, existing.guest_committed
            )));
        }

        if existing
            .host_committed
            .saturating_add(host_delta.len() as u64)
            > MAX_HOST_TRANSCRIPT_BYTES
        {
            return Err(VmError::SessionSync(format!(
                "host transcript '{}' exceeds {MAX_HOST_TRANSCRIPT_BYTES} byte cap",
                existing.filename
            )));
        }

        // Verify external host writer did NOT concurrently mutate/truncate the host file!
        let live_id = capture_file_identity(&existing.host_path).ok();
        let host_intact =
            existing.host_identity.is_some() && live_id.as_ref() == existing.host_identity.as_ref();

        if !host_intact {
            // Preserve BOTH the external host changes AND the verified complete
            // pre-divergence conversation history in an independent sibling fork!
            // Fail closed (NEVER synthesize a line-1-only lossy fork) if the full
            // prefix cannot be reconstructed and hash-verified.
            let mut fork_bytes =
                self.reconstruct_host_prefix_for_fork(existing, live_id.as_ref())?;
            if !fork_bytes.is_empty() && !fork_bytes.ends_with(b"\n") && !host_delta.is_empty() {
                fork_bytes.push(b'\n');
            }
            fork_bytes.extend_from_slice(host_delta);

            let orig_sid = _dest.orig_session_id.clone();
            let prev_sid = existing.host_session_id.clone();
            let (fork_rel_dirs, fork_name, forked_sid, migrated_grok) = if self.agent_id == "grok" {
                let (rel_dirs, fsid, migrated) = self.prepare_grok_fork_dir(
                    &existing.anchor_dir,
                    &existing.rel_dirs,
                    &orig_sid,
                    &existing.filename,
                    true,
                    extra_locks,
                )?;
                self.pending_grok_fork_map
                    .insert(orig_sid.clone(), (rel_dirs.clone(), fsid.clone()));
                (rel_dirs, existing.filename.clone(), Some(fsid), migrated)
            } else {
                let fork_name = make_conflict_fork_filename(&existing.filename);
                if self.agent_id == "codex" {
                    let fork_sid = extract_codex_sid_from_rollout_filename(&fork_name);
                    fork_bytes = rewrite_codex_session_meta_id(&fork_bytes, &fork_sid);
                    (
                        existing.rel_dirs.clone(),
                        fork_name,
                        Some(fork_sid),
                        Vec::new(),
                    )
                } else if self.agent_id == "claude" && existing.rel_dirs.len() == 1 {
                    let fork_sid = fork_name.trim_end_matches(".jsonl").to_string();
                    fork_bytes = rewrite_claude_session_id_only(&fork_bytes, &fork_sid);
                    (
                        existing.rel_dirs.clone(),
                        fork_name,
                        Some(fork_sid),
                        Vec::new(),
                    )
                } else {
                    (existing.rel_dirs.clone(), fork_name, None, Vec::new())
                }
            };
            let retry_key = make_create_retry_key(generation, start_offset, host_delta);
            let (actual_name, fork_path, committed) = match self
                .create_exclusive_or_fork_with_sync_retry(
                    rel_path,
                    &existing.anchor_dir,
                    &fork_rel_dirs,
                    &fork_name,
                    &fork_bytes,
                    &retry_key,
                    false,
                    false,
                    forked_sid.clone(),
                    "write conflict fork after external host edit",
                ) {
                Ok(res) => res,
                Err(err) => {
                    if !migrated_grok.is_empty()
                        && let Some(pending) = self.pending_create_sync.get_mut(rel_path)
                    {
                        pending.migrated_grok_companions = migrated_grok;
                    }
                    return Err(err);
                }
            };
            if self.agent_id == "claude"
                && let Some(ref fsid) = forked_sid
                && fork_rel_dirs.len() == 1
            {
                if let Err(err) = self.migrate_tracked_claude_sidecars_to_fork(
                    &orig_sid,
                    &prev_sid,
                    fsid,
                    &existing.anchor_dir,
                    &fork_rel_dirs[0],
                ) {
                    self.record_pending_create_if_written(
                        rel_path,
                        &existing.anchor_dir,
                        &fork_rel_dirs,
                        &actual_name,
                        &committed,
                        &retry_key,
                        forked_sid.clone(),
                    );
                    return Err(err);
                }
                self.record_session_fork_chain(&orig_sid, &prev_sid, fsid);
            } else if self.agent_id == "grok"
                && let Some(ref fsid) = forked_sid
            {
                self.commit_grok_fork_routing(
                    &orig_sid,
                    &prev_sid,
                    &existing.anchor_dir,
                    &fork_rel_dirs,
                    fsid,
                    &migrated_grok,
                );
            } else if self.agent_id == "codex"
                && let Some(ref fsid) = forked_sid
            {
                self.record_session_fork_chain(&orig_sid, &prev_sid, fsid);
            }
            existing.rel_dirs = fork_rel_dirs;
            existing.filename = actual_name;
            existing.host_path = fork_path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&fork_path).ok();
            existing.shadow_path = self.write_shadow_copy(rel_path, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
            if let Some(fsid) = forked_sid {
                existing.host_session_id = fsid.clone();
                if self.agent_id == "claude" {
                    existing.rewritten_session_id = Some(fsid);
                }
            }
            return Ok(true);
        }

        let mut wrote = false;
        if !host_delta.is_empty() {
            // Ensure existing host file ends with LF before appending JSONL delta so
            // unterminated native/restored files can NEVER suffer `}{` line corruption!
            let append_bytes = prepare_jsonl_append_bytes(
                &existing.host_path,
                existing.host_committed,
                host_delta,
            )?;
            let rel_refs: Vec<&str> = existing.rel_dirs.iter().map(String::as_str).collect();
            let new_len = append_regular_file_under_anchor(
                &existing.anchor_dir,
                &rel_refs,
                &existing.filename,
                &append_bytes,
            )
            .map_err(|e| {
                VmError::SessionSync(format!(
                    "anchored append to host transcript '{}': {e}",
                    existing.filename
                ))
            })?;
            existing.host_committed = new_len;
            existing.host_identity = capture_file_identity(&existing.host_path).ok();
            if let Some(ref shadow) = existing.shadow_path
                && !append_shadow_bytes(shadow, &append_bytes)
            {
                // Do not retain a stale/short shadow; rebuild or drop it so conflict
                // recovery always relies on verified hashes.
                existing.shadow_path = None;
            }
            wrote = true;
        }
        existing.guest_committed = end_offset;
        existing.last_acked_gen_off = Some((generation, end_offset));
        Ok(wrote)
    }

    // =========================================================================
    // Project-In Planners (Claude, Codex, Grok)
    // =========================================================================

    fn prepare_claude(
        &mut self,
        priority_resume_id: Option<&str>,
        only_priority: bool,
        total_bytes: &mut u64,
    ) {
        let requested_prefix = priority_resume_id.map(str::trim).filter(|s| !s.is_empty());
        let projects_root = self.provider_home_dir.join("projects");
        if !is_real_dir(&projects_root) {
            if let Some(req) = requested_prefix {
                self.priority_resume_error = Some(format!(
                    "explicit Claude `--resume {req}` failed: host Claude projects directory `{}` does not exist",
                    projects_root.display()
                ));
            }
            return;
        }
        let slug = project_dir_key(&self.host_workspace);
        let pdir = projects_root.join(&slug);
        if !is_real_dir(&pdir) {
            if let Some(req) = requested_prefix {
                self.priority_resume_error = Some(format!(
                    "explicit Claude `--resume {req}` failed: no Claude sessions found for workspace `{}`",
                    self.host_workspace.display()
                ));
            }
            return;
        }

        let Ok(entries) = fs::read_dir(&pdir) else {
            if let Some(req) = requested_prefix {
                self.priority_resume_error = Some(format!(
                    "explicit Claude `--resume {req}` failed: could not read `{}`",
                    pdir.display()
                ));
            }
            return;
        };
        let mut raw_entries: Vec<(String, PathBuf)> = Vec::new();
        let mut existing_stems: BTreeSet<String> = BTreeSet::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.starts_with('.') || !fname.ends_with(".jsonl") || fname.starts_with("agent-") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_safe_session_segment(stem) {
                continue;
            }
            existing_stems.insert(stem.to_string());
            raw_entries.push((stem.to_string(), path));
        }

        // R5 P2-01 / R6 P2-01 / R7 P2-03: Precompute deterministic compact-fork
        // chains WITHOUT an 8-hop cap from BOTH `req` AND EVERY on-disk stem
        // starting with `req` (even when an empty/invalid exact `<req>.jsonl`
        // exists on disk!) so `only_priority` filtering NEVER drops an existing
        // compact fork derived from a prefix-matched full SID!
        let mut requested_chain: BTreeSet<String> = BTreeSet::new();
        if let Some(req) = requested_prefix {
            let mut chain_seeds: Vec<String> = vec![req.to_string()];
            for stem in &existing_stems {
                if stem.starts_with(req) && stem != req {
                    chain_seeds.push(stem.clone());
                }
            }
            for seed in chain_seeds {
                requested_chain.insert(seed.clone());
                let mut cur = seed;
                let mut hops = 0usize;
                loop {
                    let next = deterministic_compact_fork_uuid("claude", &cur);
                    if next == cur || !requested_chain.insert(next.clone()) {
                        break;
                    }
                    hops += 1;
                    if !existing_stems.contains(&next) && hops >= 16 {
                        break;
                    }
                    cur = next;
                }
            }
        }

        let mut candidates: Vec<(bool, SystemTime, String, PathBuf, u64)> = Vec::new();
        let mut requested_workspace_mismatch = false;
        for (stem, path) in raw_entries {
            if only_priority
                && let Some(req) = requested_prefix
                && !requested_chain.contains(&stem)
                && !stem.starts_with(req)
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            // Verify exact workspace match when `cwd` is present (since `project_dir_key`
            // maps `/` and `-` identically and can collide across sibling paths).
            if !claude_jsonl_matches_exact_workspace(&path, &self.host_workspace_norm) {
                if requested_prefix.is_some_and(|r| stem == r || stem.starts_with(r)) {
                    requested_workspace_mismatch = true;
                }
                continue;
            }
            let is_priority = requested_prefix.is_some_and(|p| p == stem);
            // R8 P2-05: A nonempty whitespace-only (or stripped-only) exact
            // `<prefix>.jsonl` MUST NOT steal exact-match priority and suppress
            // valid full-ID prefix resolution (and its compact fork)!
            if is_priority
                && !claude_jsonl_has_projectable_record(
                    &path,
                    &self.store_spec,
                    &self.host_workspace_norm,
                )
            {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            candidates.push((is_priority, mtime, stem, path, meta.len()));
        }

        // Support unambiguous prefix matching for `--resume <short-prefix>` when no exact ID matches.
        let mut prefix_matched_sid: Option<String> = None;
        let mut ambiguous_prefix_count = 0usize;
        if let Some(req) = requested_prefix
            && !candidates.iter().any(|c| c.0)
        {
            let matching_indices: Vec<usize> = candidates
                .iter()
                .enumerate()
                .filter(|(_, c)| c.2.starts_with(req))
                .map(|(i, _)| i)
                .collect();
            if matching_indices.len() == 1 {
                let idx = matching_indices[0];
                candidates[idx].0 = true;
                prefix_matched_sid = Some(candidates[idx].2.clone());
            } else if matching_indices.len() > 1 {
                ambiguous_prefix_count = matching_indices.len();
            }
        }

        // Promote the ENTIRE multi-generation deterministic compact-fork chain
        // starting from the resolved full SID (unbounded with cycle guard) BEFORE
        // applying the 40-session cap or `only_priority` filtering!
        let resolved_requested_sid = prefix_matched_sid.as_deref().or(requested_prefix);
        if let Some(start_sid) = resolved_requested_sid {
            let mut visited_chain: BTreeSet<String> = BTreeSet::new();
            visited_chain.insert(start_sid.to_string());
            let mut cur = start_sid.to_string();
            let mut hops = 0usize;
            loop {
                let next_fork = deterministic_compact_fork_uuid("claude", &cur);
                if next_fork == cur || !visited_chain.insert(next_fork.clone()) {
                    break;
                }
                for c in &mut candidates {
                    if c.2 == next_fork {
                        c.0 = true;
                    }
                }
                hops += 1;
                if !existing_stems.contains(&next_fork) && hops >= 16 {
                    break;
                }
                cur = next_fork;
            }
        }

        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        // Identify the single most recent workspace session by `mtime` so it retains
        // full `same_sid_max_bytes` (16 MiB) direct fidelity alongside any explicitly
        // requested `--resume <sid>`, while older non-priority background sessions
        // compact lazily above 4 MiB.
        let most_recent_sid: Option<String> = candidates
            .iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)))
            .map(|c| c.2.clone());

        let mut projected_sessions = 0usize;
        let mut deferred_subagents: Vec<(String, u64)> = Vec::new();
        let mut priority_failure_detail: Option<String> = None;
        for (is_priority, mtime, sid, host_path, host_len) in candidates {
            if only_priority && !is_priority {
                continue;
            }
            if !is_priority && projected_sessions >= MAX_PROJECTED_SESSIONS {
                break;
            }
            let is_most_recent = most_recent_sid.as_deref() == Some(sid.as_str());
            let is_protected_primary = is_priority || is_most_recent;
            let effective_same_sid_max = if is_protected_primary {
                self.store_spec.same_sid_max_bytes
            } else {
                self.store_spec
                    .same_sid_max_bytes
                    .min(NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES)
            };

            if host_len <= effective_same_sid_max {
                let Some((raw, id, snap_mtime)) =
                    self.read_locked_stable_host_snapshot(&host_path, effective_same_sid_max)
                else {
                    if is_priority {
                        priority_failure_detail = Some(format!(
                            "could not read a stable snapshot of `{}` (file changed concurrently or exceeded size limit)",
                            host_path.display()
                        ));
                    }
                    continue;
                };
                let mtime_secs = system_time_to_unix_secs(snap_mtime);
                let guest_bytes = transform_jsonl_bytes(
                    &raw,
                    &self.store_spec,
                    &self.host_workspace_norm,
                    "/workspace",
                    None,
                );
                if guest_bytes.is_empty() {
                    if is_priority {
                        priority_failure_detail = Some(format!(
                            "transcript `{}` contained no projectable records",
                            host_path.display()
                        ));
                    }
                    continue;
                }
                if !is_protected_primary
                    && total_bytes.saturating_add(guest_bytes.len() as u64)
                        > MAX_PROJECTED_TOTAL_BYTES
                {
                    continue;
                }
                let guest_rel = format!(".claude/projects/-workspace/{sid}.jsonl");
                let guest_len = guest_bytes.len() as u64;
                let sha = sha256_bytes_hex(&guest_bytes);
                let stable_host_len = raw.len() as u64;

                if let (Some(req), Some(matched)) =
                    (requested_prefix, prefix_matched_sid.as_deref())
                    && matched == sid
                    && req != sid
                {
                    self.resume_sid_remaps.insert(req.to_string(), sid.clone());
                }

                self.artifacts.insert(
                    guest_rel.clone(),
                    TrackedArtifact {
                        mode: ArtifactMode::DirectSameSid,
                        anchor_dir: projects_root.clone(),
                        rel_dirs: vec![slug.clone()],
                        filename: format!("{sid}.jsonl"),
                        host_path: host_path.clone(),
                        guest_committed: guest_len,
                        host_committed: stable_host_len,
                        host_identity: Some(id),
                        shadow_path: self.write_shadow_copy(&guest_rel, &raw),
                        fallback_header_bytes: extract_first_jsonl_line_bounded(&raw),
                        last_acked_gen_off: None,
                        codex_indexed: false,
                        rewritten_session_id: None,
                        host_session_id: sid.clone(),
                    },
                );
                self.seeds.push(ProjectedSeedFile {
                    guest_rel_path: guest_rel,
                    payload: guest_bytes,
                    sha256_hex: sha,
                    mtime_secs,
                    is_priority,
                    source_session_id: sid.clone(),
                    guest_session_id: sid.clone(),
                });
                *total_bytes = total_bytes.saturating_add(guest_len);
                projected_sessions += 1;

                // Defer `<sid>/subagents/*.jsonl` sidecars until AFTER primary transcripts
                // so sidecars of an explicit `--resume` session can never starve the
                // single most recent primary session out of the 160 MiB projection budget.
                deferred_subagents.push((sid, effective_same_sid_max));
            } else {
                // Oversized host transcript (>16 MiB for priority/most-recent, or >4 MiB
                // for non-priority background siblings): use lazily cached compact projection!
                let mtime_secs = system_time_to_unix_secs(mtime);
                let fork_ns = claude_compact_fork_namespace(
                    effective_same_sid_max,
                    self.store_spec.same_sid_max_bytes,
                );
                let fork_sid = deterministic_compact_fork_uuid(fork_ns, &sid);
                let guest_rel = format!(".claude/projects/-workspace/{fork_sid}.jsonl");
                let fork_host_path = pdir.join(format!("{fork_sid}.jsonl"));

                if fork_host_path.is_file() || self.artifacts.contains_key(&guest_rel) {
                    self.resume_sid_remaps.insert(sid.clone(), fork_sid.clone());
                    if let (Some(req), Some(matched)) =
                        (requested_prefix, prefix_matched_sid.as_deref())
                        && matched == sid
                    {
                        self.resume_sid_remaps
                            .insert(req.to_string(), fork_sid.clone());
                    }
                    continue;
                }

                let Some((fork_sid, compact_guest_bytes)) = self.load_or_build_claude_compact_fork(
                    &sid,
                    &host_path,
                    host_len,
                    mtime,
                    effective_same_sid_max,
                ) else {
                    if is_priority {
                        priority_failure_detail = Some(format!(
                            "failed to compact oversized Claude transcript `{}` ({host_len} bytes) for VM projection",
                            host_path.display()
                        ));
                    }
                    continue;
                };
                if compact_guest_bytes.is_empty()
                    || (!is_protected_primary
                        && total_bytes.saturating_add(compact_guest_bytes.len() as u64)
                            > MAX_PROJECTED_TOTAL_BYTES)
                {
                    if is_priority && compact_guest_bytes.is_empty() {
                        priority_failure_detail = Some(format!(
                            "compacted Claude transcript `{}` produced empty output",
                            host_path.display()
                        ));
                    }
                    continue;
                }
                let guest_len = compact_guest_bytes.len() as u64;
                let sha = sha256_bytes_hex(&compact_guest_bytes);

                self.resume_sid_remaps.insert(sid.clone(), fork_sid.clone());
                if let (Some(req), Some(matched)) =
                    (requested_prefix, prefix_matched_sid.as_deref())
                    && matched == sid
                {
                    self.resume_sid_remaps
                        .insert(req.to_string(), fork_sid.clone());
                }
                self.artifacts.insert(
                    guest_rel.clone(),
                    TrackedArtifact {
                        mode: ArtifactMode::LazyCompactFork {
                            compact_guest_bytes: compact_guest_bytes.clone(),
                            materialized: false,
                        },
                        anchor_dir: projects_root.clone(),
                        rel_dirs: vec![slug.clone()],
                        filename: format!("{fork_sid}.jsonl"),
                        host_path: fork_host_path,
                        guest_committed: guest_len,
                        host_committed: 0,
                        host_identity: None,
                        shadow_path: None,
                        fallback_header_bytes: Vec::new(),
                        last_acked_gen_off: None,
                        codex_indexed: false,
                        rewritten_session_id: None,
                        host_session_id: fork_sid.clone(),
                    },
                );
                self.seeds.push(ProjectedSeedFile {
                    guest_rel_path: guest_rel,
                    payload: compact_guest_bytes,
                    sha256_hex: sha,
                    mtime_secs,
                    is_priority,
                    source_session_id: sid,
                    guest_session_id: fork_sid,
                });
                *total_bytes = total_bytes.saturating_add(guest_len);
                projected_sessions += 1;
            }
        }

        // Now project deferred Claude `<sid>/subagents/*.jsonl` sidecars strictly
        // within the remaining `MAX_PROJECTED_TOTAL_BYTES` (160 MiB) budget.
        for (sid, max_file_bytes) in deferred_subagents {
            self.prepare_claude_subagents(&projects_root, &slug, &sid, max_file_bytes, total_bytes);
        }

        if let Some(req) = requested_prefix {
            let effective_sid = self.remap_resume_session_id(req).unwrap_or(req);
            let seeded_requested = self.seeds.iter().any(|s| {
                s.is_priority && (s.guest_session_id == effective_sid || s.source_session_id == req)
            });
            if !seeded_requested {
                let reason = if ambiguous_prefix_count > 1 {
                    format!(
                        "explicit Claude `--resume {req}` is ambiguous ({ambiguous_prefix_count} matching sessions in workspace `{}`); pass the full session ID",
                        self.host_workspace.display()
                    )
                } else if let Some(detail) = priority_failure_detail {
                    format!("explicit Claude `--resume {req}` could not be projected: {detail}")
                } else if requested_workspace_mismatch {
                    format!(
                        "explicit Claude `--resume {req}` belongs to a different workspace than `{}`",
                        self.host_workspace.display()
                    )
                } else {
                    format!(
                        "explicit Claude `--resume {req}` was not found in host Claude sessions for workspace `{}`",
                        self.host_workspace.display()
                    )
                };
                self.priority_resume_error = Some(reason);
            }
        }
    }

    fn prepare_claude_subagents(
        &mut self,
        projects_root: &Path,
        slug: &str,
        sid: &str,
        max_file_bytes: u64,
        total_bytes: &mut u64,
    ) {
        let sub_dir = projects_root.join(slug).join(sid).join("subagents");
        if !is_real_dir(&sub_dir) {
            return;
        }
        let Ok(entries) = fs::read_dir(&sub_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.starts_with('.') || !fname.ends_with(".jsonl") {
                continue;
            }
            let Some((raw, id, snap_mtime)) =
                self.read_locked_stable_host_snapshot(&path, max_file_bytes)
            else {
                continue;
            };
            let guest_bytes = transform_jsonl_bytes(
                &raw,
                &self.store_spec,
                &self.host_workspace_norm,
                "/workspace",
                None,
            );
            if guest_bytes.is_empty()
                || total_bytes.saturating_add(guest_bytes.len() as u64) > MAX_PROJECTED_TOTAL_BYTES
            {
                continue;
            }
            let guest_rel = format!(".claude/projects/-workspace/{sid}/subagents/{fname}");
            let guest_len = guest_bytes.len() as u64;
            let sha = sha256_bytes_hex(&guest_bytes);
            let mtime_secs = system_time_to_unix_secs(snap_mtime);
            let stable_len = raw.len() as u64;

            self.artifacts.insert(
                guest_rel.clone(),
                TrackedArtifact {
                    mode: ArtifactMode::DirectSameSid,
                    anchor_dir: projects_root.to_path_buf(),
                    rel_dirs: vec![slug.to_string(), sid.to_string(), "subagents".to_string()],
                    filename: fname.to_string(),
                    host_path: path,
                    guest_committed: guest_len,
                    host_committed: stable_len,
                    host_identity: Some(id),
                    shadow_path: self.write_shadow_copy(&guest_rel, &raw),
                    fallback_header_bytes: extract_first_jsonl_line_bounded(&raw),
                    last_acked_gen_off: None,
                    codex_indexed: false,
                    rewritten_session_id: None,
                    host_session_id: sid.to_string(),
                },
            );
            self.seeds.push(ProjectedSeedFile {
                guest_rel_path: guest_rel,
                payload: guest_bytes,
                sha256_hex: sha,
                mtime_secs,
                is_priority: false,
                source_session_id: sid.to_string(),
                guest_session_id: sid.to_string(),
            });
            *total_bytes = total_bytes.saturating_add(guest_len);
        }
    }

    fn load_or_build_claude_compact_fork(
        &self,
        source_sid: &str,
        host_path: &Path,
        _host_len: u64,
        _mtime: SystemTime,
        target_max_bytes: u64,
    ) -> Option<(String, Vec<u8>)> {
        let _lock = acquire_host_session_lock(&self.state_dir, &self.agent_id, host_path).ok()?;
        let locked_meta = fs::symlink_metadata(host_path).ok()?;
        if locked_meta.file_type().is_symlink() || !locked_meta.is_file() {
            return None;
        }
        let host_len = locked_meta.len();
        let mtime = locked_meta.modified().unwrap_or(UNIX_EPOCH);
        let fork_ns =
            claude_compact_fork_namespace(target_max_bytes, self.store_spec.same_sid_max_bytes);
        let fork_sid = deterministic_compact_fork_uuid(fork_ns, source_sid);

        let (mtime_secs, mtime_nanos) = mtime
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        let path_hash = sha256_bytes_hex(host_path.to_string_lossy().as_bytes());
        let cache_dir = self.state_dir.join("compact-cache").join("claude");
        let cap_suffix = if target_max_bytes < self.store_spec.same_sid_max_bytes {
            format!("-cap{target_max_bytes}")
        } else {
            String::new()
        };
        let cache_file = cache_dir.join(format!(
            "{}-{}-{}-{}-r{}-t2{}.jsonl",
            &path_hash[..16],
            host_len,
            mtime_secs,
            mtime_nanos,
            COMPACT_CACHE_REV,
            cap_suffix
        ));

        if let Ok(meta) = fs::symlink_metadata(&cache_file)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() > 0
            && meta.len() <= target_max_bytes
            && let Ok(cached) = fs::read(&cache_file)
        {
            return Some((fork_sid, cached));
        }

        // Build compact representation directly via `ClaudeCode::read_session` +
        // `ClaudeCode::write_session_to_home` into a private temporary directory.
        // If even canonical messages exceed `target_max_bytes`, progressively trim
        // oversized tool outputs and older turns so giant sessions NEVER vanish!
        let mut canonical = ClaudeCode.read_session(host_path).ok()?;
        if canonical.messages.is_empty() {
            return None;
        }
        canonical.workspace = Some(PathBuf::from("/workspace"));

        let render_canonical = |sess: &crate::model::CanonicalSession| -> Option<Vec<u8>> {
            let tmp = tempfile::tempdir().ok()?;
            let claude_home = tmp.path().join(".claude");
            let written = ClaudeCode
                .write_session_to_home(&claude_home, sess, &WriteOptions { force: true })
                .ok()?;
            let rendered_path = written.paths.first()?;
            let raw = fs::read(rendered_path).ok()?;
            (!raw.is_empty()).then_some(raw)
        };

        let mut compact_raw = render_canonical(&canonical)?;
        if compact_raw.len() as u64 > target_max_bytes {
            trim_canonical_tool_outputs(&mut canonical, 4000);
            compact_raw = render_canonical(&canonical)?;
        }
        while compact_raw.len() as u64 > target_max_bytes && canonical.messages.len() > 1 {
            let keep = (canonical.messages.len() / 2).max(1);
            let drop_n = canonical.messages.len().saturating_sub(keep);
            if !trim_canonical_leading_turns_safely(&mut canonical, drop_n) {
                break;
            }
            compact_raw = render_canonical(&canonical)?;
        }
        if compact_raw.len() as u64 > target_max_bytes {
            trim_canonical_tool_outputs(&mut canonical, 512);
        }
        sanitize_canonical_tool_relationships(&mut canonical);
        if canonical.messages.is_empty() {
            return None;
        }
        compact_raw = render_canonical(&canonical)?;
        if compact_raw.is_empty() || compact_raw.len() as u64 > target_max_bytes {
            return None;
        }
        // Rewrite `sessionId` inside the rendered compact lines to our deterministic
        // `fork_sid` so filename and embedded sessionId agree cleanly across restarts.
        let compact_clean = rewrite_claude_session_id_and_workspace(
            &compact_raw,
            &self.store_spec,
            &self.host_workspace_norm,
            "/workspace",
            &fork_sid,
        );
        if compact_clean.is_empty() {
            return None;
        }

        let _ = fs::create_dir_all(&cache_dir);
        if let Some(fname) = cache_file.file_name().and_then(|n| n.to_str()) {
            let _ = write_regular_file_under_anchor(&cache_dir, &[], fname, &compact_clean, false);
        }

        Some((fork_sid, compact_clean))
    }

    fn prepare_codex(
        &mut self,
        priority_resume_id: Option<&str>,
        only_priority: bool,
        total_bytes: &mut u64,
    ) {
        let requested_prefix = priority_resume_id.map(str::trim).filter(|s| !s.is_empty());
        let sessions_root = self.provider_home_dir.join("sessions");
        if !is_real_dir(&sessions_root) {
            if let Some(req) = requested_prefix {
                self.priority_resume_error = Some(format!(
                    "explicit Codex resume `{req}` failed: host Codex sessions directory `{}` does not exist",
                    sessions_root.display()
                ));
            }
            return;
        }

        struct CodexCandidate {
            is_priority: bool,
            mtime: SystemTime,
            sid: String,
            rel_dirs: Vec<String>,
            filename: String,
            host_path: PathBuf,
        }
        let mut candidates: Vec<CodexCandidate> = Vec::new();
        let mut matching_workspace_sids: BTreeSet<String> = BTreeSet::new();
        let mut oversized_requested: Option<(String, u64)> = None;
        let mut workspace_mismatch_requested: Option<String> = None;

        for entry in walkdir::WalkDir::new(&sessions_root)
            .follow_links(false)
            .max_depth(5)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.starts_with('.')
                || !fname.ends_with(".jsonl")
                || !fname.starts_with("rollout-")
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let fname_sid = extract_codex_sid_from_rollout_filename(fname);
            if meta.len() > self.store_spec.same_sid_max_bytes {
                if let Some(req) = requested_prefix {
                    if let Some((sid, rollout_cwd)) = inspect_codex_rollout_meta(path) {
                        if normalize_workspace_prefix(&rollout_cwd) == self.host_workspace_norm
                            && (sid == req || sid.starts_with(req))
                        {
                            // R5 P1-03: Count same-workspace oversized matches in
                            // prefix ambiguity detection so an oversized sibling can
                            // never be dropped to make another sibling look unique!
                            matching_workspace_sids.insert(sid);
                            oversized_requested = Some((path.display().to_string(), meta.len()));
                        } else if sid == req || sid.starts_with(req) {
                            workspace_mismatch_requested = Some(rollout_cwd);
                        }
                    } else if fname_sid == req || fname_sid.starts_with(req) {
                        matching_workspace_sids.insert(fname_sid);
                        oversized_requested = Some((path.display().to_string(), meta.len()));
                    }
                }
                continue;
            }
            let Some((sid, rollout_cwd)) = inspect_codex_rollout_meta(path) else {
                continue;
            };
            if normalize_workspace_prefix(&rollout_cwd) != self.host_workspace_norm {
                if requested_prefix.is_some_and(|req| sid == req || sid.starts_with(req)) {
                    workspace_mismatch_requested = Some(rollout_cwd);
                }
                continue;
            }
            if requested_prefix.is_some_and(|req| sid == req || sid.starts_with(req)) {
                matching_workspace_sids.insert(sid.clone());
            }
            let Ok(rel) = path.strip_prefix(&sessions_root) else {
                continue;
            };
            let parts: Option<Vec<String>> = rel
                .components()
                .map(|c| c.as_os_str().to_str().map(str::to_string))
                .collect();
            let Some(mut parts) = parts else {
                continue;
            };
            if parts.len() != 4 {
                continue;
            }
            let filename = parts.pop().expect("len == 4");
            let is_priority = requested_prefix.is_some_and(|p| p == sid);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            candidates.push(CodexCandidate {
                is_priority,
                mtime,
                sid,
                rel_dirs: parts,
                filename,
                host_path: path.to_path_buf(),
            });
        }

        let mut ambiguous_prefix_count = 0usize;
        if let Some(req) = requested_prefix
            && !candidates.iter().any(|c| c.is_priority)
            && !matching_workspace_sids.contains(req)
        {
            if matching_workspace_sids.len() > 1 {
                ambiguous_prefix_count = matching_workspace_sids.len();
            } else {
                let matching_indices: Vec<usize> = candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.sid.starts_with(req))
                    .map(|(i, _)| i)
                    .collect();
                if matching_indices.len() == 1 {
                    let idx = matching_indices[0];
                    candidates[idx].is_priority = true;
                    self.resume_sid_remaps
                        .insert(req.to_string(), candidates[idx].sid.clone());
                } else if matching_indices.len() > 1 {
                    ambiguous_prefix_count = matching_indices.len();
                }
            }
        }

        candidates.sort_by(|a, b| {
            b.is_priority
                .cmp(&a.is_priority)
                .then_with(|| b.mtime.cmp(&a.mtime))
                .then_with(|| a.sid.cmp(&b.sid))
        });

        let mut projected = 0usize;
        let mut priority_failure_detail: Option<String> = None;
        for CodexCandidate {
            is_priority,
            mtime: _,
            sid,
            rel_dirs,
            filename,
            host_path,
        } in candidates
        {
            if only_priority && !is_priority {
                continue;
            }
            if !is_priority && projected >= MAX_PROJECTED_SESSIONS {
                break;
            }
            let Some((raw, id, snap_mtime)) = self
                .read_locked_stable_host_snapshot(&host_path, self.store_spec.same_sid_max_bytes)
            else {
                if is_priority {
                    priority_failure_detail = Some(format!(
                        "could not read a stable snapshot of `{}` (file changed concurrently or exceeded {} byte limit)",
                        host_path.display(),
                        self.store_spec.same_sid_max_bytes
                    ));
                }
                continue;
            };
            // Rewrite host_workspace -> /workspace AND translate model_provider -> "local"
            // inside guest projection so Codex CLI routes resumed sessions through CageShim.
            let guest_bytes = transform_jsonl_bytes(
                &raw,
                &self.store_spec,
                &self.host_workspace_norm,
                "/workspace",
                Some("local"),
            );
            if guest_bytes.is_empty()
                || (!is_priority
                    && total_bytes.saturating_add(guest_bytes.len() as u64)
                        > MAX_PROJECTED_TOTAL_BYTES)
            {
                if is_priority && guest_bytes.is_empty() {
                    priority_failure_detail = Some(format!(
                        "Codex rollout `{}` produced empty projectable transcript",
                        host_path.display()
                    ));
                }
                continue;
            }
            let guest_rel = format!(".codex/sessions/{}/{}", rel_dirs.join("/"), filename);
            let guest_len = guest_bytes.len() as u64;
            let stable_len = raw.len() as u64;
            let sha = sha256_bytes_hex(&guest_bytes);

            self.artifacts.insert(
                guest_rel.clone(),
                TrackedArtifact {
                    mode: ArtifactMode::DirectSameSid,
                    anchor_dir: sessions_root.clone(),
                    rel_dirs,
                    filename,
                    host_path,
                    guest_committed: guest_len,
                    host_committed: stable_len,
                    host_identity: Some(id),
                    shadow_path: self.write_shadow_copy(&guest_rel, &raw),
                    fallback_header_bytes: extract_first_jsonl_line_bounded(&raw),
                    last_acked_gen_off: None,
                    codex_indexed: true,
                    rewritten_session_id: None,
                    host_session_id: sid.clone(),
                },
            );
            self.seeds.push(ProjectedSeedFile {
                guest_rel_path: guest_rel,
                payload: guest_bytes,
                sha256_hex: sha,
                mtime_secs: system_time_to_unix_secs(snap_mtime),
                is_priority,
                source_session_id: sid.clone(),
                guest_session_id: sid,
            });
            *total_bytes = total_bytes.saturating_add(guest_len);
            projected += 1;
        }

        if let Some(req) = requested_prefix {
            let seeded_requested = self.seeds.iter().any(|s| s.is_priority);
            if !seeded_requested {
                let reason = if ambiguous_prefix_count > 1 {
                    format!(
                        "explicit Codex resume `{req}` is ambiguous ({ambiguous_prefix_count} matching rollouts in workspace `{}`); pass the full session ID",
                        self.host_workspace.display()
                    )
                } else if let Some((path, size)) = oversized_requested {
                    format!(
                        "explicit Codex resume `{req}` failed: rollout `{path}` ({size} bytes) exceeds the {} byte projection limit",
                        self.store_spec.same_sid_max_bytes
                    )
                } else if let Some(detail) = priority_failure_detail {
                    format!("explicit Codex resume `{req}` could not be projected: {detail}")
                } else if let Some(other_ws) = workspace_mismatch_requested {
                    format!(
                        "explicit Codex resume `{req}` belongs to workspace `{other_ws}`, not `{}`",
                        self.host_workspace.display()
                    )
                } else {
                    format!(
                        "explicit Codex resume `{req}` was not found in host Codex sessions for workspace `{}`",
                        self.host_workspace.display()
                    )
                };
                self.priority_resume_error = Some(reason);
            }
        }
    }

    fn prepare_grok(
        &mut self,
        priority_resume_id: Option<&str>,
        only_priority: bool,
        total_bytes: &mut u64,
    ) {
        let requested_prefix = priority_resume_id.map(str::trim).filter(|s| !s.is_empty());
        let sessions_root = self.provider_home_dir.join("sessions");
        if !is_real_dir(&sessions_root) {
            if let Some(req) = requested_prefix {
                self.priority_resume_error = Some(format!(
                    "explicit Grok `--resume {req}` failed: host Grok sessions directory `{}` does not exist",
                    sessions_root.display()
                ));
            }
            return;
        }
        let (host_group, _) = crate::providers::grok::group_dir_name(&self.host_workspace);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let group_dir = sessions_root.join(&host_group);
        if !is_real_dir(&group_dir) {
            if let Some(req) = requested_prefix {
                self.priority_resume_error = Some(format!(
                    "explicit Grok `--resume {req}` failed: no Grok sessions found for workspace `{}`",
                    self.host_workspace.display()
                ));
            }
            return;
        }

        let mut sdirs: Vec<(bool, SystemTime, String, PathBuf)> = Vec::new();
        let mut matching_workspace_sids: BTreeSet<String> = BTreeSet::new();
        let mut oversized_requested: Option<(String, u64)> = None;
        let entries = match fs::read_dir(&group_dir) {
            Ok(e) => e,
            Err(err) => {
                if let Some(req) = requested_prefix {
                    self.priority_resume_error = Some(format!(
                        "explicit Grok `--resume {req}` failed: could not enumerate `{}`: {err}",
                        group_dir.display()
                    ));
                }
                return;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !is_real_dir(&path) {
                continue;
            }
            let Some(sid) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_safe_session_segment(sid) {
                continue;
            }
            let updates = path.join("updates.jsonl");
            let Ok(meta) = fs::symlink_metadata(&updates) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            if requested_prefix.is_some_and(|req| sid == req || sid.starts_with(req)) {
                matching_workspace_sids.insert(sid.to_string());
            }
            if meta.len() > self.store_spec.same_sid_max_bytes {
                if requested_prefix.is_some_and(|req| sid == req || sid.starts_with(req)) {
                    oversized_requested = Some((updates.display().to_string(), meta.len()));
                }
                continue;
            }
            let is_priority = requested_prefix.is_some_and(|p| p == sid);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            sdirs.push((is_priority, mtime, sid.to_string(), path));
        }

        let mut ambiguous_prefix_count = 0usize;
        if let Some(req) = requested_prefix
            && !sdirs.iter().any(|c| c.0)
            && !matching_workspace_sids.contains(req)
        {
            if matching_workspace_sids.len() > 1 {
                ambiguous_prefix_count = matching_workspace_sids.len();
            } else {
                let matching_indices: Vec<usize> = sdirs
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.2.starts_with(req))
                    .map(|(i, _)| i)
                    .collect();
                if matching_indices.len() == 1 {
                    let idx = matching_indices[0];
                    sdirs[idx].0 = true;
                    self.resume_sid_remaps
                        .insert(req.to_string(), sdirs[idx].2.clone());
                } else if matching_indices.len() > 1 {
                    ambiguous_prefix_count = matching_indices.len();
                }
            }
        }

        sdirs.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut projected = 0usize;
        let mut priority_failure_detail: Option<String> = None;
        for (is_priority, mtime, sid, sdir) in sdirs {
            if only_priority && !is_priority {
                continue;
            }
            if !is_priority && projected >= MAX_PROJECTED_SESSIONS {
                break;
            }
            // Hold the Grok session-level lock while capturing all files for this
            // session directory so updates.jsonl + chat_history.jsonl + summary.json
            // form one consistent baseline.
            let Ok(_session_lock) =
                acquire_host_session_lock(&self.state_dir, &self.agent_id, &sdir)
            else {
                continue;
            };
            for fname in ["updates.jsonl", "chat_history.jsonl", "summary.json"] {
                let path = sdir.join(fname);
                let Some((raw, id, _snap_mtime)) =
                    read_stable_host_snapshot_unlocked(&path, self.store_spec.same_sid_max_bytes)
                else {
                    if is_priority && fname == "updates.jsonl" {
                        priority_failure_detail = Some(format!(
                            "could not read stable snapshot of `{}`",
                            path.display()
                        ));
                    }
                    continue;
                };
                let guest_bytes = if fname.ends_with(".jsonl") {
                    transform_jsonl_bytes(
                        &raw,
                        &self.store_spec,
                        &self.host_workspace_norm,
                        "/workspace",
                        None,
                    )
                } else {
                    match rewrite_single_json_doc_to_guest(
                        &raw,
                        &self.store_spec,
                        &self.host_workspace_norm,
                    ) {
                        Ok(b) => b,
                        Err(_) => continue,
                    }
                };
                if guest_bytes.is_empty()
                    || (!is_priority
                        && total_bytes.saturating_add(guest_bytes.len() as u64)
                            > MAX_PROJECTED_TOTAL_BYTES)
                {
                    if is_priority && fname == "updates.jsonl" && guest_bytes.is_empty() {
                        priority_failure_detail = Some(format!(
                            "Grok transcript `{}` produced empty projectable bytes",
                            path.display()
                        ));
                    }
                    continue;
                }
                let guest_rel = format!(".grok/sessions/{guest_group}/{sid}/{fname}");
                let guest_len = guest_bytes.len() as u64;
                let stable_len = raw.len() as u64;
                let sha = sha256_bytes_hex(&guest_bytes);

                self.artifacts.insert(
                    guest_rel.clone(),
                    TrackedArtifact {
                        mode: ArtifactMode::DirectSameSid,
                        anchor_dir: sessions_root.clone(),
                        rel_dirs: vec![host_group.clone(), sid.clone()],
                        filename: fname.to_string(),
                        host_path: path,
                        guest_committed: guest_len,
                        host_committed: stable_len,
                        host_identity: Some(id),
                        shadow_path: fname
                            .ends_with(".jsonl")
                            .then(|| self.write_shadow_copy(&guest_rel, &raw))
                            .flatten(),
                        fallback_header_bytes: if fname.ends_with(".jsonl") {
                            extract_first_jsonl_line_bounded(&raw)
                        } else {
                            Vec::new()
                        },
                        last_acked_gen_off: None,
                        codex_indexed: false,
                        rewritten_session_id: None,
                        host_session_id: sid.clone(),
                    },
                );
                self.seeds.push(ProjectedSeedFile {
                    guest_rel_path: guest_rel,
                    payload: guest_bytes,
                    sha256_hex: sha,
                    mtime_secs: system_time_to_unix_secs(mtime),
                    is_priority: is_priority && fname == "updates.jsonl",
                    source_session_id: sid.clone(),
                    guest_session_id: sid.clone(),
                });
                *total_bytes = total_bytes.saturating_add(guest_len);
            }
            projected += 1;
        }

        if let Some(req) = requested_prefix {
            let seeded_requested = self.seeds.iter().any(|s| s.is_priority);
            if !seeded_requested {
                let reason = if ambiguous_prefix_count > 1 {
                    format!(
                        "explicit Grok `--resume {req}` is ambiguous ({ambiguous_prefix_count} matching sessions in workspace `{}`); pass the full session ID",
                        self.host_workspace.display()
                    )
                } else if let Some((path, size)) = oversized_requested {
                    format!(
                        "explicit Grok `--resume {req}` failed: transcript `{path}` ({size} bytes) exceeds the {} byte projection limit",
                        self.store_spec.same_sid_max_bytes
                    )
                } else if let Some(detail) = priority_failure_detail {
                    format!("explicit Grok `--resume {req}` could not be projected: {detail}")
                } else {
                    format!(
                        "explicit Grok `--resume {req}` was not found in host Grok sessions for workspace `{}`",
                        self.host_workspace.display()
                    )
                };
                self.priority_resume_error = Some(reason);
            }
        }
    }

    fn read_locked_stable_host_snapshot(
        &self,
        host_path: &Path,
        max_bytes: u64,
    ) -> Option<(Vec<u8>, FileIdentity, SystemTime)> {
        let _lock = acquire_host_session_lock(&self.state_dir, &self.agent_id, host_path).ok()?;
        read_stable_host_snapshot_unlocked(host_path, max_bytes)
    }

    fn write_shadow_copy(&self, key: &str, bytes: &[u8]) -> Option<PathBuf> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_HOST_TRANSCRIPT_BYTES {
            return None;
        }
        if fs::create_dir_all(&self.shadow_dir).is_err() {
            return None;
        }
        let hash = sha256_bytes_hex(key.as_bytes());
        let fname = format!("{}.shadow", &hash[..24]);
        write_regular_file_under_anchor(&self.shadow_dir, &[], &fname, bytes, false).ok()
    }

    fn reconstruct_host_prefix_for_fork(
        &self,
        existing: &TrackedArtifact,
        live_id: Option<&FileIdentity>,
    ) -> Result<Vec<u8>, VmError> {
        if existing.host_committed == 0 {
            return Ok(Vec::new());
        }
        // 1. Fast path for external append: read `[0..host_committed]` directly
        //    from `existing.host_path` and verify FULL SHA-256 == `prev.full_sha256`.
        if existing.host_committed <= MAX_HOST_TRANSCRIPT_BYTES
            && let (Some(prev), Some(live)) = (existing.host_identity.as_ref(), live_id)
            && live.len >= existing.host_committed
            && let Ok(mut f) = File::open(&existing.host_path)
        {
            let mut prefix = vec![0u8; existing.host_committed as usize];
            if f.read_exact(&mut prefix).is_ok() && sha256_bytes_hex(&prefix) == prev.full_sha256 {
                return Ok(prefix);
            }
        }
        // 2. Full history recovery after external host truncation / deletion /
        //    rewrite: load the verified pre-divergence committed transcript from
        //    our private per-launch shadow copy!
        if let Some(ref shadow) = existing.shadow_path
            && let Some(prev) = existing.host_identity.as_ref()
            && let Ok(bytes) = fs::read(shadow)
            && bytes.len() as u64 == existing.host_committed
            && sha256_bytes_hex(&bytes) == prev.full_sha256
        {
            return Ok(bytes);
        }
        // 3. Refuse lossy line-1 fallback: fail closed so the host sends
        //    `durable: false` and guestd preserves the complete guest file!
        Err(VmError::SessionSync(format!(
            "cannot reconstruct verified complete prefix ({} bytes) for '{}' during conflict recovery; refusing lossy fork",
            existing.host_committed, existing.filename
        )))
    }

    fn lock_target_for_dest(&self, dest: &AuthorizedHostDest) -> PathBuf {
        if self.agent_id == "grok" && dest.rel_dirs.len() >= 2 {
            // Serialize all Grok files (`updates.jsonl`, `chat_history.jsonl`,
            // `summary.json`) under the active session directory lock so metadata
            // writes never race with transcript writes or directory forks, and
            // another launch opening a forked Grok dir directly acquires the SAME lock.
            dest.anchor_dir
                .join(&dest.rel_dirs[0])
                .join(&dest.rel_dirs[1])
        } else {
            dest.full_path.clone()
        }
    }

    fn lock_target_for_rel_and_dest(&self, rel_path: &str, dest: &AuthorizedHostDest) -> PathBuf {
        let expected_sidecar_dirs =
            (self.agent_id == "claude" && dest.rel_dirs.len() >= 2).then(|| {
                self.artifacts
                    .get(rel_path)
                    .map(|a| a.rel_dirs.as_slice())
                    .unwrap_or(dest.rel_dirs.as_slice())
            });
        if let Some(pending) = self.pending_create_sync.get(rel_path) {
            let pending_is_stale_claude_sidecar = expected_sidecar_dirs
                .is_some_and(|expected| pending.rel_dirs.as_slice() != expected);
            if !pending_is_stale_claude_sidecar {
                if self.agent_id == "grok"
                    && let Some(parent) = pending.host_path.parent()
                {
                    return parent.to_path_buf();
                }
                return pending.host_path.clone();
            }
        }
        if let Some(existing) = self.artifacts.get(rel_path) {
            if self.agent_id == "grok"
                && let Some(parent) = existing.host_path.parent()
            {
                return parent.to_path_buf();
            }
            return existing.host_path.clone();
        }
        self.lock_target_for_dest(dest)
    }

    fn apply_active_fork_to_dest(&self, mut dest: AuthorizedHostDest) -> AuthorizedHostDest {
        let fork_sid = self
            .session_fork_map
            .get(&dest.orig_session_id)
            .or_else(|| {
                (self.agent_id == "grok")
                    .then(|| {
                        self.pending_grok_fork_map
                            .get(&dest.orig_session_id)
                            .map(|(_, sid)| sid)
                    })
                    .flatten()
            });
        let Some(fork_sid) = fork_sid else {
            return dest;
        };
        match self.agent_id.as_str() {
            "grok" if dest.rel_dirs.len() == 2 => {
                dest.rel_dirs[1] = fork_sid.clone();
                dest.full_path = dest
                    .anchor_dir
                    .join(&dest.rel_dirs[0])
                    .join(fork_sid)
                    .join(&dest.filename);
                dest.session_id = fork_sid.clone();
                dest.forked_session = true;
            }
            "claude" if dest.rel_dirs.len() == 3 => {
                // `<slug>/<sid>/(subagents|tool-results)/<file>` -> route sidecars to forked SID.
                dest.rel_dirs[1] = fork_sid.clone();
                dest.full_path = dest
                    .anchor_dir
                    .join(&dest.rel_dirs[0])
                    .join(fork_sid)
                    .join(&dest.rel_dirs[2])
                    .join(&dest.filename);
                dest.session_id = fork_sid.clone();
                dest.forked_session = true;
            }
            _ => {}
        }
        dest
    }

    // =========================================================================
    // Fail-Closed Host Destination Resolver
    // =========================================================================

    fn resolve_authorized_host_destination(
        &self,
        guest_rel_path: &str,
        kind: SyncArtifactKind,
    ) -> Result<AuthorizedHostDest, VmError> {
        if guest_rel_path.is_empty()
            || guest_rel_path.len() > 512
            || guest_rel_path.starts_with('/')
            || guest_rel_path.ends_with('/')
            || guest_rel_path.contains('\\')
            || guest_rel_path.contains('\0')
            || guest_rel_path.contains("//")
            || guest_rel_path.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(VmError::SessionSync(format!(
                "invalid guest session write-back path '{guest_rel_path}'"
            )));
        }

        let parts: Vec<&str> = guest_rel_path.split('/').collect();
        for seg in &parts {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(VmError::SessionSync(format!(
                    "path traversal rejected in write-back path '{guest_rel_path}'"
                )));
            }
        }
        let filename = *parts.last().expect("non-empty parts");
        if filename.starts_with('.') {
            return Err(VmError::SessionSync(format!(
                "hidden dotfile rejected in write-back path '{guest_rel_path}'"
            )));
        }

        match self.agent_id.as_str() {
            "claude" => {
                let anchor_dir = self.provider_home_dir.join("projects");
                let host_slug = project_dir_key(&self.host_workspace);
                match parts.as_slice() {
                    [".claude", "projects", "-workspace", file]
                        if kind == SyncArtifactKind::Transcript =>
                    {
                        let stem = file.strip_suffix(".jsonl").ok_or_else(|| {
                            VmError::SessionSync(format!(
                                "Claude transcript must end with .jsonl: '{guest_rel_path}'"
                            ))
                        })?;
                        if !is_safe_session_segment(stem) {
                            return Err(VmError::SessionSync(format!(
                                "invalid Claude session id '{stem}'"
                            )));
                        }
                        let full_path = anchor_dir.join(&host_slug).join(file);
                        Ok(AuthorizedHostDest {
                            anchor_dir,
                            rel_dirs: vec![host_slug],
                            filename: (*file).to_string(),
                            full_path,
                            orig_session_id: stem.to_string(),
                            session_id: stem.to_string(),
                            forked_session: false,
                        })
                    }
                    [".claude", "projects", "-workspace", sid, "subagents", file]
                        if kind == SyncArtifactKind::Transcript =>
                    {
                        if !is_safe_session_segment(sid) || !file.ends_with(".jsonl") {
                            return Err(VmError::SessionSync(format!(
                                "invalid Claude subagent path '{guest_rel_path}'"
                            )));
                        }
                        let stem = file.trim_end_matches(".jsonl");
                        if !is_safe_session_segment(stem) {
                            return Err(VmError::SessionSync(format!(
                                "invalid Claude subagent filename '{file}'"
                            )));
                        }
                        let full_path = anchor_dir
                            .join(&host_slug)
                            .join(sid)
                            .join("subagents")
                            .join(file);
                        Ok(AuthorizedHostDest {
                            anchor_dir,
                            rel_dirs: vec![host_slug, (*sid).to_string(), "subagents".to_string()],
                            filename: (*file).to_string(),
                            full_path,
                            orig_session_id: (*sid).to_string(),
                            session_id: (*sid).to_string(),
                            forked_session: false,
                        })
                    }
                    [
                        ".claude",
                        "projects",
                        "-workspace",
                        sid,
                        "tool-results",
                        file,
                    ] if kind == SyncArtifactKind::Attachment => {
                        if !is_safe_session_segment(sid) || !is_safe_attachment_filename(file) {
                            return Err(VmError::SessionSync(format!(
                                "invalid Claude tool-results path '{guest_rel_path}'"
                            )));
                        }
                        let full_path = anchor_dir
                            .join(&host_slug)
                            .join(sid)
                            .join("tool-results")
                            .join(file);
                        Ok(AuthorizedHostDest {
                            anchor_dir,
                            rel_dirs: vec![
                                host_slug,
                                (*sid).to_string(),
                                "tool-results".to_string(),
                            ],
                            filename: (*file).to_string(),
                            full_path,
                            orig_session_id: (*sid).to_string(),
                            session_id: (*sid).to_string(),
                            forked_session: false,
                        })
                    }
                    _ => Err(VmError::SessionSync(format!(
                        "disallowed Claude host write-back path '{guest_rel_path}'"
                    ))),
                }
            }
            "codex" => {
                if kind != SyncArtifactKind::Transcript {
                    return Err(VmError::SessionSync(format!(
                        "disallowed Codex artifact kind {kind:?} for '{guest_rel_path}'"
                    )));
                }
                let anchor_dir = self.provider_home_dir.join("sessions");
                match parts.as_slice() {
                    [".codex", "sessions", year, month, day, file] => {
                        let valid_date = year.len() == 4
                            && year.bytes().all(|b| b.is_ascii_digit())
                            && month.len() == 2
                            && month.bytes().all(|b| b.is_ascii_digit())
                            && day.len() == 2
                            && day.bytes().all(|b| b.is_ascii_digit());
                        let valid_rollout = file.starts_with("rollout-")
                            && file.ends_with(".jsonl")
                            && is_safe_rollout_filename(file);
                        if !valid_date || !valid_rollout {
                            return Err(VmError::SessionSync(format!(
                                "invalid Codex rollout path '{guest_rel_path}'"
                            )));
                        }
                        let sid = extract_codex_sid_from_rollout_filename(file);
                        let full_path = anchor_dir.join(year).join(month).join(day).join(file);
                        Ok(AuthorizedHostDest {
                            anchor_dir,
                            rel_dirs: vec![
                                (*year).to_string(),
                                (*month).to_string(),
                                (*day).to_string(),
                            ],
                            filename: (*file).to_string(),
                            full_path,
                            orig_session_id: sid.clone(),
                            session_id: sid,
                            forked_session: false,
                        })
                    }
                    _ => Err(VmError::SessionSync(format!(
                        "disallowed Codex host write-back path '{guest_rel_path}'"
                    ))),
                }
            }
            "grok" => {
                let anchor_dir = self.provider_home_dir.join("sessions");
                let (host_group, _) = crate::providers::grok::group_dir_name(&self.host_workspace);
                let (guest_group, _) =
                    crate::providers::grok::group_dir_name(Path::new("/workspace"));
                match parts.as_slice() {
                    [".grok", "sessions", group, sid, file] if *group == guest_group => {
                        if !is_safe_session_segment(sid) {
                            return Err(VmError::SessionSync(format!(
                                "invalid Grok session id '{sid}'"
                            )));
                        }
                        let allowed = matches!(
                            (*file, kind),
                            (
                                "updates.jsonl" | "chat_history.jsonl",
                                SyncArtifactKind::Transcript
                            ) | ("summary.json", SyncArtifactKind::Metadata)
                        );
                        if !allowed {
                            return Err(VmError::SessionSync(format!(
                                "disallowed Grok artifact '{file}' ({kind:?})"
                            )));
                        }
                        let full_path = anchor_dir.join(&host_group).join(sid).join(file);
                        Ok(AuthorizedHostDest {
                            anchor_dir,
                            rel_dirs: vec![host_group, (*sid).to_string()],
                            filename: (*file).to_string(),
                            full_path,
                            orig_session_id: (*sid).to_string(),
                            session_id: (*sid).to_string(),
                            forked_session: false,
                        })
                    }
                    _ => Err(VmError::SessionSync(format!(
                        "disallowed Grok host write-back path '{guest_rel_path}'"
                    ))),
                }
            }
            other => Err(VmError::SessionSync(format!(
                "provider '{other}' is not configured for host-authoritative write-back"
            ))),
        }
    }
}

impl Drop for HostSessionProjection {
    fn drop(&mut self) {
        if self.shadow_dir.exists() {
            let _ = fs::remove_dir_all(&self.shadow_dir);
        }
    }
}

fn append_shadow_bytes(shadow_path: &Path, delta: &[u8]) -> bool {
    use std::io::Write as _;
    fs::OpenOptions::new()
        .append(true)
        .open(shadow_path)
        .and_then(|mut f| f.write_all(delta))
        .is_ok()
}

#[derive(Debug, Clone)]
struct AuthorizedHostDest {
    anchor_dir: PathBuf,
    rel_dirs: Vec<String>,
    filename: String,
    full_path: PathBuf,
    orig_session_id: String,
    session_id: String,
    forked_session: bool,
}

// =========================================================================
// Structural JSON Transformation (Top-Level + Declared Nested Paths ONLY)
// =========================================================================

fn transform_jsonl_bytes(
    raw: &[u8],
    store_spec: &SessionStoreSpec,
    from_ws_norm: &str,
    to_ws_norm: &str,
    codex_model_provider_rewrite: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let line_trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if line_trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(line_trimmed) else {
            out.extend_from_slice(line_trimmed);
            out.push(b'\n');
            continue;
        };
        let Ok(mut val) = serde_json::from_str::<Value>(text) else {
            // Preserve unparseable lines verbatim without losing data.
            out.extend_from_slice(line_trimmed);
            out.push(b'\n');
            continue;
        };

        if should_strip_record(&val, store_spec.strip_record_types) {
            continue;
        }

        let mut mutated =
            rewrite_declared_workspace_fields(&mut val, store_spec, from_ws_norm, to_ws_norm);
        if let Some(target_provider) = codex_model_provider_rewrite
            && rewrite_codex_session_meta_provider(&mut val, target_provider)
        {
            mutated = true;
        }

        if mutated && let Ok(encoded) = serde_json::to_string(&val) {
            out.extend_from_slice(encoded.as_bytes());
            out.push(b'\n');
            continue;
        }
        // Zero-mutation fast path: preserve exact original bytes (including key order)!
        out.extend_from_slice(line_trimmed);
        out.push(b'\n');
    }
    out
}

fn rewrite_single_json_doc_to_guest(
    raw: &[u8],
    store_spec: &SessionStoreSpec,
    host_ws_norm: &str,
) -> Result<Vec<u8>, VmError> {
    rewrite_single_json_doc(raw, store_spec, host_ws_norm, "/workspace")
}

fn rewrite_single_json_doc_to_host(
    raw: &[u8],
    store_spec: &SessionStoreSpec,
    host_ws_norm: &str,
) -> Result<Vec<u8>, VmError> {
    rewrite_single_json_doc(raw, store_spec, "/workspace", host_ws_norm)
}

fn rewrite_single_json_doc(
    raw: &[u8],
    store_spec: &SessionStoreSpec,
    from_ws_norm: &str,
    to_ws_norm: &str,
) -> Result<Vec<u8>, VmError> {
    let mut val: Value = serde_json::from_slice(raw)
        .map_err(|e| VmError::SessionSync(format!("parse metadata JSON: {e}")))?;
    let _ = rewrite_declared_workspace_fields(&mut val, store_spec, from_ws_norm, to_ws_norm);
    serde_json::to_vec_pretty(&val)
        .map_err(|e| VmError::SessionSync(format!("serialize metadata JSON: {e}")))
}

fn should_strip_record(val: &Value, strip_types: &[&str]) -> bool {
    if strip_types.is_empty() {
        return false;
    }
    val.as_object()
        .and_then(|obj| obj.get("type"))
        .and_then(Value::as_str)
        .is_some_and(|t| strip_types.contains(&t))
}

/// Rewrites ONLY declared top-level JSON keys and explicit nested pointer paths
/// (NEVER recursing into `message`, `content`, `tool_use.input`, or `thinking`).
fn rewrite_declared_workspace_fields(
    val: &mut Value,
    store_spec: &SessionStoreSpec,
    from_ws_norm: &str,
    to_ws_norm: &str,
) -> bool {
    let mut mutated = false;
    let Some(obj) = val.as_object_mut() else {
        return false;
    };

    for &key in store_spec.path_rewrite_json_keys {
        if let Some(Value::String(s)) = obj.get_mut(key)
            && let Some(replaced) = rewrite_workspace_prefix(s, from_ws_norm, to_ws_norm)
        {
            *s = replaced;
            mutated = true;
        }
    }

    for &path in store_spec.nested_workspace_paths {
        if path.is_empty() {
            continue;
        }
        let mut cursor: Option<&mut Value> = obj.get_mut(path[0]);
        for &seg in &path[1..] {
            cursor = cursor
                .and_then(|v| v.as_object_mut())
                .and_then(|m| m.get_mut(seg));
        }
        if let Some(Value::String(s)) = cursor
            && let Some(replaced) = rewrite_workspace_prefix(s, from_ws_norm, to_ws_norm)
        {
            *s = replaced;
            mutated = true;
        }
    }

    mutated
}

fn rewrite_codex_session_meta_provider(val: &mut Value, target_provider: &str) -> bool {
    let Some(obj) = val.as_object_mut() else {
        return false;
    };
    if obj.get("type").and_then(Value::as_str) != Some("session_meta") {
        return false;
    }
    let Some(payload) = obj.get_mut("payload").and_then(Value::as_object_mut) else {
        return false;
    };
    match payload.get_mut("model_provider") {
        Some(Value::String(cur)) if cur != target_provider => {
            // Only rewrite guest `"local"` -> host provider on write-back, or host -> `"local"`
            // on project-in!
            if target_provider == "local" || cur == "local" {
                *cur = target_provider.to_string();
                return true;
            }
            false
        }
        _ => false,
    }
}

fn rewrite_workspace_prefix(
    candidate: &str,
    from_ws_norm: &str,
    to_ws_norm: &str,
) -> Option<String> {
    if from_ws_norm.is_empty() || to_ws_norm.is_empty() {
        return None;
    }
    let norm = candidate.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    if trimmed == from_ws_norm {
        return Some(to_ws_norm.to_string());
    }
    if let Some(rest) = norm.strip_prefix(from_ws_norm)
        && rest.starts_with('/')
    {
        return Some(format!("{to_ws_norm}{rest}"));
    }
    None
}

// =========================================================================
// Helpers: Workspace Verification, File Identity, Locks, Codex Indexing
// =========================================================================

fn canonical_workspace_path(ws: &Path) -> PathBuf {
    fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf())
}

fn normalize_workspace_prefix(raw: &str) -> String {
    let s = raw.replace('\\', "/");
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() && s.starts_with('/') {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn system_time_to_unix_secs(t: SystemTime) -> Option<i64> {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

fn is_safe_session_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && !seg.starts_with('.')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_safe_rollout_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 180
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_safe_attachment_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn claude_compact_fork_namespace(target_max_bytes: u64, same_sid_max_bytes: u64) -> &'static str {
    if target_max_bytes < same_sid_max_bytes {
        "claude-bg"
    } else {
        "claude"
    }
}

fn deterministic_compact_fork_uuid(agent_id: &str, source_sid: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(COMPACT_FORK_NAMESPACE.as_bytes());
    h.update(format!("{agent_id}:{source_sid}:r{COMPACT_CACHE_REV}").as_bytes());
    let digest = h.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

fn rewrite_claude_session_id_and_workspace(
    raw: &[u8],
    store_spec: &SessionStoreSpec,
    from_ws_norm: &str,
    to_ws_norm: &str,
    target_sid: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for line in raw.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(trimmed) else {
            continue;
        };
        let Ok(mut val) = serde_json::from_str::<Value>(text) else {
            continue;
        };
        if should_strip_record(&val, store_spec.strip_record_types) {
            continue;
        }
        let _ = rewrite_declared_workspace_fields(&mut val, store_spec, from_ws_norm, to_ws_norm);
        if let Some(obj) = val.as_object_mut()
            && obj.contains_key("sessionId")
        {
            obj.insert(
                "sessionId".to_string(),
                Value::String(target_sid.to_string()),
            );
        }
        if let Ok(encoded) = serde_json::to_string(&val) {
            out.extend_from_slice(encoded.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

fn provider_alias_matches(incoming: &str, canonical: &str) -> bool {
    let lower = incoming.trim().to_ascii_lowercase();
    let norm = match lower.as_str() {
        "claude" | "claude-code" | "cc" => "claude",
        "codex" | "cod" => "codex",
        "grok" | "xai" => "grok",
        "agy" | "antigravity" | "antigravity-cli" => "agy",
        other => other,
    };
    norm == canonical
}

fn make_conflict_fork_filename(orig: &str) -> String {
    let fresh = Uuid::new_v4();
    if let Some(stem) = orig.strip_suffix(".jsonl") {
        if stem.starts_with("rollout-") {
            // Preserve `rollout-YYYY-MM-DDTHH-MM-SS-<uuid>.jsonl` naming pattern for Codex,
            // stripping any full 36-char trailing UUID rather than only its final segment.
            let prefix = if stem.len() > 37
                && stem.as_bytes()[stem.len() - 37] == b'-'
                && Uuid::parse_str(&stem[stem.len() - 36..]).is_ok()
            {
                &stem[..stem.len() - 37]
            } else {
                stem
            };
            return format!("{prefix}-{fresh}.jsonl");
        }
        return format!("{fresh}.jsonl");
    }
    format!("{fresh}-{orig}")
}

fn extract_first_jsonl_line_bounded(raw: &[u8]) -> Vec<u8> {
    let cap = raw.len().min(256 * 1024);
    let slice = &raw[..cap];
    let Some(nl) = slice.iter().position(|&b| b == b'\n') else {
        return Vec::new();
    };
    slice[..=nl].to_vec()
}

fn rewrite_codex_session_meta_id(raw: &[u8], new_sid: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut replaced = false;
    for line in raw.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if !replaced
            && let Ok(text) = std::str::from_utf8(trimmed)
            && let Ok(mut val) = serde_json::from_str::<Value>(text)
            && val.get("type").and_then(Value::as_str) == Some("session_meta")
            && let Some(payload) = val.get_mut("payload").and_then(Value::as_object_mut)
        {
            payload.insert("id".to_string(), Value::String(new_sid.to_string()));
            if payload.contains_key("session_id") {
                payload.insert("session_id".to_string(), Value::String(new_sid.to_string()));
            }
            if let Ok(encoded) = serde_json::to_string(&val) {
                out.extend_from_slice(encoded.as_bytes());
                out.push(b'\n');
                replaced = true;
                continue;
            }
        }
        out.extend_from_slice(trimmed);
        out.push(b'\n');
    }
    out
}

fn sanitize_canonical_tool_relationships(session: &mut crate::model::CanonicalSession) {
    let mut seen_call_ids: BTreeSet<String> = BTreeSet::new();
    for msg in &mut session.messages {
        msg.tool_results.retain(|tr| {
            tr.call_id
                .as_deref()
                .is_some_and(|id| !id.is_empty() && seen_call_ids.contains(id))
        });
        for tc in &msg.tool_calls {
            if let Some(id) = tc.id.as_deref().filter(|s| !s.is_empty()) {
                seen_call_ids.insert(id.to_string());
            }
        }
    }
    session.messages.retain(|msg| {
        !msg.content.trim().is_empty() || !msg.tool_calls.is_empty() || !msg.tool_results.is_empty()
    });
    for (i, msg) in session.messages.iter_mut().enumerate() {
        msg.idx = i;
    }
}

/// Drops at least `min_drop` leading messages while aligning the cut to a clean
/// conversational turn boundary so `tool_use` / `tool_result` pairs are never
/// split across the cut, then sanitizes all remaining tool-call relationships.
fn trim_canonical_leading_turns_safely(
    session: &mut crate::model::CanonicalSession,
    min_drop: usize,
) -> bool {
    let len = session.messages.len();
    if len <= 1 || min_drop == 0 {
        return false;
    }
    let is_clean_turn_start = |m: &crate::model::CanonicalMessage| {
        matches!(m.role, crate::model::MessageRole::User) && m.tool_results.is_empty()
    };

    let target = min_drop.min(len - 1);
    if let Some(cut) = (target..len)
        .find(|&i| is_clean_turn_start(&session.messages[i]))
        .or_else(|| {
            (1..target)
                .rev()
                .find(|&i| is_clean_turn_start(&session.messages[i]))
        })
    {
        session.messages.drain(0..cut);
    } else if is_clean_turn_start(&session.messages[0]) {
        // Single-turn tool loop: preserve the initiating user prompt at index 0
        // and trim older intermediate tool-call steps so the compacted session
        // never loses its opening user message or starts with an assistant turn.
        let cut = (target..len)
            .find(|&i| session.messages[i].tool_results.is_empty())
            .or_else(|| {
                (1..target)
                    .rev()
                    .find(|&i| session.messages[i].tool_results.is_empty())
            })
            .unwrap_or(target);
        if cut > 1 {
            session.messages.drain(1..cut);
        } else {
            return false;
        }
    } else {
        session.messages.drain(0..target);
    }
    sanitize_canonical_tool_relationships(session);
    session.messages.len() < len
}

fn trim_canonical_tool_outputs(session: &mut crate::model::CanonicalSession, max_chars: usize) {
    let truncate_str = |s: &mut String, limit: usize| {
        if s.len() > limit {
            let mut end = limit;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
            s.push_str("\n...[truncated for VM projection]");
        }
    };
    for msg in &mut session.messages {
        truncate_str(&mut msg.content, max_chars * 4);
        for tc in &mut msg.tool_calls {
            if let Ok(encoded) = serde_json::to_string(&tc.arguments)
                && encoded.len() > max_chars
            {
                tc.arguments = serde_json::json!({
                    "_truncated": true,
                    "original_bytes": encoded.len(),
                });
            }
        }
        for tr in &mut msg.tool_results {
            truncate_str(&mut tr.content, max_chars);
        }
        if let Ok(encoded) = serde_json::to_string(&msg.extra)
            && encoded.len() > max_chars
        {
            msg.extra = Value::Null;
        }
    }
}

fn extract_codex_sid_from_rollout_filename(filename: &str) -> String {
    let stem = filename.trim_end_matches(".jsonl");
    // Standard Codex rollout filename ends with a 36-char UUID.
    if stem.len() >= 36 {
        let candidate = &stem[stem.len() - 36..];
        if Uuid::parse_str(candidate).is_ok() {
            return candidate.to_string();
        }
    }
    stem.to_string()
}

/// Checks the first few JSONL lines of a Claude transcript to verify its `cwd`
/// belongs to `exact_host_ws_norm` (exact match or subdirectory inside `exact_host_ws_norm`,
/// rejecting unrelated sibling directories that hash to the same `project_dir_key`).
fn claude_jsonl_matches_exact_workspace(path: &Path, exact_host_ws_norm: &str) -> bool {
    let Ok(f) = File::open(path) else {
        return false;
    };
    let reader = BufReader::new(f);
    for line in reader.lines().take(24).flatten() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(cwd) = val.get("cwd").and_then(Value::as_str) {
            let norm = normalize_workspace_prefix(cwd);
            if norm == exact_host_ws_norm {
                return true;
            }
            if let Some(rest) = norm.strip_prefix(exact_host_ws_norm)
                && rest.starts_with('/')
            {
                return true;
            }
            return false;
        }
    }
    // Transcript had no `cwd` in its first 24 lines (e.g. summary-only prefix); trust
    // its placement under the project directory.
    true
}

fn inspect_codex_rollout_meta(path: &Path) -> Option<(String, String)> {
    let f = File::open(path).ok()?;
    let reader = BufReader::new(f);
    for line in reader.lines().take(12).flatten() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("type").and_then(Value::as_str) != Some("session_meta") {
            continue;
        }
        let payload = val.get("payload")?.as_object()?;
        let id = payload.get("id")?.as_str()?.trim().to_string();
        let cwd = payload.get("cwd")?.as_str()?.trim().to_string();
        if !id.is_empty() && !cwd.is_empty() {
            return Some((id, cwd));
        }
    }
    None
}

pub(crate) fn detect_host_codex_model_provider(real_home: &Path) -> String {
    let codex_home = resolve_native_provider_home("codex", real_home);
    detect_host_codex_model_provider_in_codex_home(&codex_home)
}

pub(crate) fn detect_host_codex_model_provider_in_codex_home(codex_home: &Path) -> String {
    let cfg_path = codex_home.join("config.toml");
    if let Ok(text) = fs::read_to_string(&cfg_path)
        && let Ok(val) = text.parse::<toml::Value>()
        && let Some(prov) = val.get("model_provider").and_then(toml::Value::as_str)
    {
        let trimmed = prov.trim();
        if !trimmed.is_empty() && trimmed != "local" {
            return trimmed.to_string();
        }
    }
    "openai".to_string()
}

static INVOCATION_CWD: OnceLock<PathBuf> = OnceLock::new();

/// Captures the process's original working directory once (call at startup and
/// before any `std::env::set_current_dir`, e.g. in `bh resume` / `bh restore`).
pub fn capture_invocation_cwd() -> Option<&'static Path> {
    if let Some(cwd) = INVOCATION_CWD.get() {
        return Some(cwd.as_path());
    }
    let cwd = std::env::current_dir().ok()?;
    let _ = INVOCATION_CWD.set(cwd);
    INVOCATION_CWD.get().map(PathBuf::as_path)
}

/// Anchors a relative provider path against `cwd` while strictly preserving
/// filesystem symlink semantics around `..` (R10-P1-03):
/// - Never lexically collapses `..` (which would turn `/a/link/../profile` into
///   `/a/profile` when `/a/link -> /b/sub` actually resolves to `/b/profile`!).
/// - Strips only benign `.` (`CurDir`) components.
/// - When `..` is present, resolves the prefix UP TO AND INCLUDING the last `..`
///   via `fs::canonicalize` (preserving exact kernel symlink resolution while
///   keeping any trailing leaf component's own symlink identity intact for
///   downstream symlink checks!). If that prefix does not exist yet, retains the
///   exact absolute `cwd`-anchored path verbatim so the OS resolves it identically.
fn anchor_relative_path_preserving_symlinks(cwd: &Path, rel: &Path) -> PathBuf {
    let mut joined = cwd.to_path_buf();
    let mut last_parent_idx: Option<usize> = None;
    let mut rel_parts: Vec<std::path::Component<'_>> = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => {}
            other => {
                if matches!(other, std::path::Component::ParentDir) {
                    last_parent_idx = Some(rel_parts.len());
                }
                rel_parts.push(other);
                joined.push(other.as_os_str());
            }
        }
    }
    if let Some(idx) = last_parent_idx {
        let mut prefix = cwd.to_path_buf();
        for comp in &rel_parts[..=idx] {
            prefix.push(comp.as_os_str());
        }
        if let Ok(mut resolved) = fs::canonicalize(&prefix) {
            for comp in &rel_parts[idx + 1..] {
                resolved.push(comp.as_os_str());
            }
            return resolved;
        }
    }
    joined
}

/// Resolves a provider home environment variable value (`CLAUDE_HOME`,
/// `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GROK_HOME`):
/// - Returns `None` ONLY when empty or all-whitespace.
/// - Preserves non-blank raw bytes verbatim without trimming trailing spaces
///   (valid on Unix, R9 P2-06).
/// - Anchors relative paths against `base_cwd` (original invocation cwd) while
///   preserving kernel symlink semantics around `..` (R9 P1-08 / R10-P1-03).
pub fn resolve_provider_env_path_with_cwd(
    raw: std::ffi::OsString,
    base_cwd: Option<&Path>,
) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    if let Some(s) = raw.to_str()
        && s.trim().is_empty()
    {
        return None;
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return Some(path);
    }
    match base_cwd {
        Some(cwd) => Some(anchor_relative_path_preserving_symlinks(cwd, &path)),
        None => Some(path),
    }
}

/// Resolves a provider home environment variable value against the captured
/// process invocation directory.
pub fn resolve_provider_env_path(raw: std::ffi::OsString) -> Option<PathBuf> {
    resolve_provider_env_path_with_cwd(raw, capture_invocation_cwd())
}

/// Resolves a provider's native host home directory, honoring supported
/// relocation environment variables (`CLAUDE_HOME`/`CLAUDE_CONFIG_DIR`,
/// `CODEX_HOME`, `GROK_HOME`) when `real_home` matches the active user's home.
pub fn resolve_native_provider_home(agent_id: &str, real_home: &Path) -> PathBuf {
    let allow_env = dirs::home_dir().as_deref().is_some_and(|h| h == real_home);
    resolve_native_provider_home_with_env_and_cwd(
        agent_id,
        real_home,
        capture_invocation_cwd(),
        |k| allow_env.then(|| std::env::var_os(k)).flatten(),
    )
}

/// Pure helper resolving a provider's native host home using a custom env lookup.
pub fn resolve_native_provider_home_with_env<F>(
    agent_id: &str,
    real_home: &Path,
    get_env: F,
) -> PathBuf
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    resolve_native_provider_home_with_env_and_cwd(
        agent_id,
        real_home,
        capture_invocation_cwd(),
        get_env,
    )
}

/// Pure helper resolving a provider's native host home using a custom env lookup
/// and explicit invocation working directory for relative env values.
pub fn resolve_native_provider_home_with_env_and_cwd<F>(
    agent_id: &str,
    real_home: &Path,
    base_cwd: Option<&Path>,
    mut get_env: F,
) -> PathBuf
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let resolve_var = |v: Option<std::ffi::OsString>| -> Option<PathBuf> {
        resolve_provider_env_path_with_cwd(v?, base_cwd)
    };
    match agent_id {
        "claude" | "claude-code" | "cc" => resolve_var(get_env("CLAUDE_HOME"))
            .or_else(|| resolve_var(get_env("CLAUDE_CONFIG_DIR")))
            .unwrap_or_else(|| real_home.join(".claude")),
        "codex" | "cod" => {
            resolve_var(get_env("CODEX_HOME")).unwrap_or_else(|| real_home.join(".codex"))
        }
        "grok" | "xai" | "grk" => {
            resolve_var(get_env("GROK_HOME")).unwrap_or_else(|| real_home.join(".grok"))
        }
        "agy" | "antigravity" | "antigravity-cli" => {
            real_home.join(".gemini").join("antigravity-cli")
        }
        _ => real_home.to_path_buf(),
    }
}

fn try_index_new_codex_host_rollout(
    codex_home: &Path,
    session_id: &str,
    rollout_path: &Path,
    host_workspace: &Path,
) -> bool {
    crate::providers::codex::register_host_thread_if_missing_in_codex_home(
        codex_home,
        session_id,
        rollout_path,
        host_workspace,
    )
    .unwrap_or(false)
}

fn rewrite_claude_session_id_only(raw: &[u8], target_sid: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(trimmed)
            && let Ok(mut val) = serde_json::from_str::<Value>(text)
            && let Some(obj) = val.as_object_mut()
            && obj.contains_key("sessionId")
        {
            obj.insert(
                "sessionId".to_string(),
                Value::String(target_sid.to_string()),
            );
            if let Ok(encoded) = serde_json::to_string(&val) {
                out.extend_from_slice(encoded.as_bytes());
                out.push(b'\n');
                continue;
            }
        }
        out.extend_from_slice(trimmed);
        out.push(b'\n');
    }
    out
}

fn rewrite_grok_summary_session_id(raw: &[u8], target_sid: &str) -> Vec<u8> {
    let Ok(mut val) = serde_json::from_slice::<Value>(raw) else {
        return raw.to_vec();
    };
    if let Some(obj) = val.as_object_mut() {
        if obj.contains_key("id") {
            obj.insert("id".to_string(), Value::String(target_sid.to_string()));
        }
        if obj.contains_key("session_id") {
            obj.insert(
                "session_id".to_string(),
                Value::String(target_sid.to_string()),
            );
        }
    }
    serde_json::to_vec_pretty(&val).unwrap_or_else(|_| raw.to_vec())
}

fn grok_host_dir_has_existing_session(anchor_dir: &Path, rel_dirs: &[String]) -> bool {
    let dir = rel_dirs
        .iter()
        .fold(anchor_dir.to_path_buf(), |acc, s| acc.join(s));
    ["summary.json", "updates.jsonl", "chat_history.jsonl"]
        .iter()
        .any(|name| fs::symlink_metadata(dir.join(name)).is_ok())
}

fn is_ignored_grok_non_session_path(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
    matches!(
        parts.as_slice(),
        [".grok", "sessions", group, "prompt_history.jsonl"] if *group == guest_group
    ) || matches!(
        parts.as_slice(),
        [".grok", "sessions", "session_search.sqlite"]
    )
}

/// Ensures appending `host_delta` onto an existing JSONL file cannot create
/// corrupted `}{` concatenated objects when the existing file lacks a trailing LF.
/// Fails closed if the existing file ends with an incomplete/malformed JSON record.
fn prepare_jsonl_append_bytes<'a>(
    host_path: &Path,
    existing_len: u64,
    host_delta: &'a [u8],
) -> Result<Cow<'a, [u8]>, VmError> {
    if existing_len == 0 || host_delta.is_empty() {
        return Ok(Cow::Borrowed(host_delta));
    }
    let mut f = File::open(host_path).map_err(|e| {
        VmError::SessionSync(format!(
            "inspect tail of '{}' before append: {e}",
            host_path.display()
        ))
    })?;
    f.seek(SeekFrom::Start(existing_len - 1)).map_err(|e| {
        VmError::SessionSync(format!(
            "seek tail of '{}' before append: {e}",
            host_path.display()
        ))
    })?;
    let mut last = [0u8; 1];
    f.read_exact(&mut last).map_err(|e| {
        VmError::SessionSync(format!(
            "read last byte of '{}' before append: {e}",
            host_path.display()
        ))
    })?;
    if last[0] == b'\n' {
        return Ok(Cow::Borrowed(host_delta));
    }

    // Existing file lacks trailing LF: inspect the final line (bounded to 4 MiB)
    // and insert `\n` ONLY if it parses as a complete JSON record.
    let inspect_len = existing_len.min(4 * 1024 * 1024);
    f.seek(SeekFrom::Start(existing_len - inspect_len))
        .map_err(|e| {
            VmError::SessionSync(format!("seek tail line of '{}': {e}", host_path.display()))
        })?;
    let mut tail_buf = vec![0u8; inspect_len as usize];
    f.read_exact(&mut tail_buf).map_err(|e| {
        VmError::SessionSync(format!("read tail line of '{}': {e}", host_path.display()))
    })?;
    let last_line_start = tail_buf
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |pos| pos + 1);
    let last_line = tail_buf[last_line_start..]
        .strip_suffix(b"\r")
        .unwrap_or(&tail_buf[last_line_start..]);
    if serde_json::from_slice::<Value>(last_line).is_err() {
        return Err(VmError::SessionSync(format!(
            "refusing JSONL append onto incomplete/unterminated record at tail of '{}'",
            host_path.display()
        )));
    }
    let mut separated = Vec::with_capacity(1 + host_delta.len());
    separated.push(b'\n');
    separated.extend_from_slice(host_delta);
    Ok(Cow::Owned(separated))
}

fn file_ctime_stamp(meta: &fs::Metadata) -> Option<(i64, i64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.ctime(), meta.ctime_nsec()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn read_stable_host_snapshot_unlocked(
    host_path: &Path,
    max_bytes: u64,
) -> Option<(Vec<u8>, FileIdentity, SystemTime)> {
    for _ in 0..3 {
        let meta_before = fs::symlink_metadata(host_path).ok()?;
        if meta_before.file_type().is_symlink() || !meta_before.is_file() {
            return None;
        }
        let expected_len = meta_before.len();
        if expected_len == 0 || expected_len > max_bytes {
            return None;
        }
        let (dev_before, ino_before) = file_dev_ino(&meta_before);
        let mtime_before = meta_before.modified().ok();
        let ctime_before = file_ctime_stamp(&meta_before);

        let f = File::open(host_path).ok()?;
        let f_meta_before = f.metadata().ok()?;
        let (f_dev, f_ino) = file_dev_ino(&f_meta_before);
        if f_dev != dev_before
            || f_ino != ino_before
            || f_meta_before.len() != expected_len
            || f_meta_before.modified().ok() != mtime_before
            || file_ctime_stamp(&f_meta_before) != ctime_before
        {
            continue;
        }

        let mut raw = Vec::with_capacity(expected_len as usize);
        if (&f)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut raw)
            .is_err()
        {
            return None;
        }
        if raw.len() as u64 > max_bytes {
            return None;
        }
        let f_meta_after = f.metadata().ok()?;
        let meta_after = fs::symlink_metadata(host_path).ok()?;
        let (dev_after, ino_after) = file_dev_ino(&meta_after);
        let (f_dev_after, f_ino_after) = file_dev_ino(&f_meta_after);
        if dev_after == dev_before
            && ino_after == ino_before
            && f_dev_after == dev_before
            && f_ino_after == ino_before
            && meta_after.len() == raw.len() as u64
            && f_meta_after.len() == raw.len() as u64
            && raw.len() as u64 == expected_len
            && meta_after.modified().ok() == mtime_before
            && f_meta_after.modified().ok() == mtime_before
            && file_ctime_stamp(&meta_after) == ctime_before
            && file_ctime_stamp(&f_meta_after) == ctime_before
        {
            let mtime = meta_after.modified().unwrap_or(UNIX_EPOCH);
            let id = file_identity_from_bytes(dev_after, ino_after, &raw);
            return Some((raw, id, mtime));
        }
    }
    None
}

fn file_identity_from_bytes(dev: u64, ino: u64, raw: &[u8]) -> FileIdentity {
    let len = raw.len() as u64;
    let head_len = raw.len().min(64 * 1024);
    let head_sha256 = sha256_bytes_hex(&raw[..head_len]);
    let full_sha256 = sha256_bytes_hex(raw);
    let tail_len = raw.len().min(4 * 1024);
    let tail_sha256 = sha256_bytes_hex(&raw[raw.len() - tail_len..]);
    FileIdentity {
        dev,
        ino,
        len,
        head_sha256,
        tail_sha256,
        full_sha256,
    }
}

fn capture_file_identity(path: &Path) -> std::io::Result<FileIdentity> {
    use sha2::{Digest as _, Sha256};

    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let len = meta.len();
    let (dev, ino) = file_dev_ino(&meta);

    let mut f = File::open(path)?;
    let mut full_hasher = Sha256::new();
    let mut head_buf = Vec::with_capacity((len as usize).min(64 * 1024));
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        full_hasher.update(&buf[..n]);
        if head_buf.len() < 64 * 1024 {
            let take = (64 * 1024 - head_buf.len()).min(n);
            head_buf.extend_from_slice(&buf[..take]);
        }
    }
    let head_sha256 = sha256_bytes_hex(&head_buf);
    let full_digest = full_hasher.finalize();
    let mut full_sha256 = String::with_capacity(64);
    for b in full_digest {
        use std::fmt::Write as _;
        let _ = write!(&mut full_sha256, "{b:02x}");
    }

    let tail_len = (len as usize).min(4 * 1024);
    let mut tail = vec![0u8; tail_len];
    if tail_len > 0 {
        f.seek(SeekFrom::Start(len - tail_len as u64))?;
        f.read_exact(&mut tail)?;
    }
    let tail_sha256 = sha256_bytes_hex(&tail);

    Ok(FileIdentity {
        dev,
        ino,
        len,
        head_sha256,
        tail_sha256,
        full_sha256,
    })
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

fn acquire_host_session_lock(
    state_dir: &Path,
    agent_id: &str,
    host_path: &Path,
) -> Result<File, VmError> {
    let locks_dir = state_dir.join("session-locks");
    fs::create_dir_all(&locks_dir)?;
    let hash = sha256_bytes_hex(format!("{agent_id}:{}", host_path.to_string_lossy()).as_bytes());
    let lock_path = locks_dir.join(format!("{}.lock", &hash[..24]));
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock()
        .map_err(|e| VmError::SessionSync(format!("acquire host session lock: {e}")))?;
    Ok(file)
}

fn acquire_ordered_host_session_locks(
    state_dir: &Path,
    agent_id: &str,
    targets: &[PathBuf],
) -> Result<Vec<File>, VmError> {
    let mut unique: Vec<PathBuf> = targets.to_vec();
    unique.sort();
    unique.dedup();
    let mut guards = Vec::with_capacity(unique.len());
    for target in &unique {
        guards.push(acquire_host_session_lock(state_dir, agent_id, target)?);
    }
    Ok(guards)
}

fn claude_jsonl_has_projectable_record(
    path: &Path,
    store_spec: &SessionStoreSpec,
    host_workspace_norm: &str,
) -> bool {
    let Ok(f) = File::open(path) else {
        return false;
    };
    let mut reader = BufReader::new(f);
    let mut line = Vec::new();
    let mut inspected_bytes = 0usize;
    let mut inspected_lines = 0usize;
    const PROBE_MAX_LINES: usize = 64;
    const PROBE_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
    // R9 P2-05 / R10-P2-07: Always read COMPLETE lines (never slice mid-record)
    // and inspect up to 64 lines / 4 MiB so an oversized 300 KiB stripped
    // `session-owner` line followed by a valid user record still discovers the
    // valid transcript!
    while inspected_lines < PROBE_MAX_LINES && inspected_bytes < PROBE_MAX_TOTAL_BYTES {
        line.clear();
        let Ok(n) = reader
            .by_ref()
            .take(MAX_HOST_TRANSCRIPT_BYTES)
            .read_until(b'\n', &mut line)
        else {
            return false;
        };
        if n == 0 {
            break;
        }
        inspected_lines += 1;
        inspected_bytes = inspected_bytes.saturating_add(n);
        if !transform_jsonl_bytes(&line, store_spec, host_workspace_norm, "/workspace", None)
            .is_empty()
        {
            return true;
        }
    }
    false
}

fn is_already_exists_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::AlreadyExists)
    })
}

enum GrokRefreshOutcome {
    Refreshed(Vec<(String, Vec<u8>)>),
    NativeConflictInFork,
}

fn make_create_retry_key(generation: u64, start_offset: u64, delta: &[u8]) -> String {
    format!("{generation}:{start_offset}:{}", sha256_bytes_hex(delta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_adapter::{AgentAdapter, ClaudeAdapter, CodexAdapter, GrokAdapter};

    fn make_state_dir(base: &Path) -> PathBuf {
        let state = base.join("state");
        fs::create_dir_all(&state).unwrap();
        state
    }

    fn make_chunk(
        provider: &str,
        kind: SyncArtifactKind,
        rel_path: &str,
        generation: u64,
        offset: u64,
        bytes: &[u8],
        eof: bool,
    ) -> ControlMessage {
        ControlMessage::SessionSyncChunk {
            account_key: "acct-26".to_string(),
            provider: provider.to_string(),
            kind,
            rel_path: rel_path.to_string(),
            generation,
            offset,
            total_bytes: if eof {
                Some(offset + bytes.len() as u64)
            } else {
                None
            },
            sha256_hex: sha256_bytes_hex(bytes),
            data_b64: BASE64.encode(bytes),
            eof,
        }
    }

    #[test]
    fn claude_same_sid_projection_strips_session_owner_preserves_host_prefix_and_appends_turns() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("proj-a");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = project_dir_key(&ws_canon);
        let pdir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&pdir).unwrap();

        let sid = "11111111-1111-4111-8111-111111111111";
        let host_file = pdir.join(format!("{sid}.jsonl"));
        let original_host = format!(
            "{{\"type\":\"session-owner\",\"accountUuid\":\"acct-secret-1\",\"organizationUuid\":\"org-1\",\"sessionId\":\"{sid}\"}}\n\
             {{\"type\":\"user\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"input\":{{\"cwd\":\"{}/nested-keep\"}}}}]}}}}\n",
            ws_canon.display(),
            ws_canon.display()
        );
        fs::write(&host_file, &original_host).unwrap();

        let state_dir = make_state_dir(tmp.path());
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });

        assert_eq!(proj.seed_items().len(), 1);
        let seed = &proj.seed_items()[0];
        assert_eq!(seed.guest_session_id, sid);
        let seed_txt = String::from_utf8(seed.payload.clone()).unwrap();
        assert!(
            !seed_txt.contains("session-owner") && !seed_txt.contains("acct-secret-1"),
            "session-owner must be stripped from guest projection"
        );
        assert!(seed_txt.contains("\"cwd\":\"/workspace\""));
        // Tool arguments inside message.content MUST NOT be blindly rewritten!
        assert!(seed_txt.contains("nested-keep"));
        assert!(seed_txt.contains(&ws_canon.display().to_string()));

        // Guest appends a new turn starting at seed.payload.len() (including a guest session-owner).
        let new_guest_turn = format!(
            "{{\"type\":\"session-owner\",\"accountUuid\":\"guest-acct\",\"sessionId\":\"{sid}\"}}\n\
             {{\"type\":\"assistant\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"assistant\",\"content\":\"SOLVED\"}}}}\n"
        );
        let guest_rel = format!(".claude/projects/-workspace/{sid}.jsonl");
        let chunk = make_chunk(
            "claude",
            SyncArtifactKind::Transcript,
            &guest_rel,
            1,
            seed.payload.len() as u64,
            new_guest_turn.as_bytes(),
            true,
        );
        let outcome = proj.apply_chunk(&chunk).unwrap();
        assert!(matches!(
            outcome,
            ProjectionApplyOutcome::Ack {
                generation: 1,
                durable: true,
                ..
            }
        ));

        // Duplicate retry after dropped ACK MUST be idempotent (zero duplicate turns!).
        let retry_outcome = proj.apply_chunk(&chunk).unwrap();
        assert!(matches!(
            retry_outcome,
            ProjectionApplyOutcome::Ack {
                generation: 1,
                durable: true,
                ..
            }
        ));

        let final_host = fs::read_to_string(&host_file).unwrap();
        assert!(
            final_host.starts_with(&original_host),
            "original host prefix MUST remain byte-for-byte identical"
        );
        let appended_part = &final_host[original_host.len()..];
        assert!(!appended_part.contains("guest-acct"));
        assert!(appended_part.contains(&format!("\"cwd\":\"{}\"", ws_canon.display())));
        assert_eq!(final_host.matches("SOLVED").count(), 1);
    }

    #[test]
    fn writeback_rejects_config_files_traversal_symlinks_and_tombstones() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let state_dir = make_state_dir(tmp.path());

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: false,
        });

        for bad_path in [
            ".claude/settings.json",
            ".claude.json",
            ".claude/CLAUDE.md",
            ".claude/projects/-workspace/../evil.jsonl",
            ".claude/projects/-other/11111111-1111-4111-8111-111111111111.jsonl",
            ".claude/projects/-workspace/.hidden.jsonl",
            ".claude/projects/-workspace/not_jsonl.txt",
        ] {
            let chunk = make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                bad_path,
                1,
                0,
                b"{}\n",
                true,
            );
            assert!(
                proj.apply_chunk(&chunk).is_err(),
                "must reject dangerous write-back path '{bad_path}'"
            );
        }

        // Tombstone and Database artifacts MUST be rejected fail-closed.
        for bad_kind in [SyncArtifactKind::Tombstone, SyncArtifactKind::Database] {
            let chunk = make_chunk(
                "claude",
                bad_kind,
                ".claude/projects/-workspace/11111111-1111-4111-8111-111111111111.jsonl",
                1,
                0,
                b"{}\n",
                true,
            );
            assert!(proj.apply_chunk(&chunk).is_err());
        }

        // Symlinked target directory under `~/.claude/projects/<slug>` MUST be rejected!
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            let projects_root = home.join(".claude/projects");
            fs::create_dir_all(&projects_root).unwrap();
            let slug = project_dir_key(&ws_canon);
            std::os::unix::fs::symlink(&outside, projects_root.join(&slug)).unwrap();

            let chunk = make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                ".claude/projects/-workspace/22222222-2222-4222-8222-222222222222.jsonl",
                1,
                0,
                b"{\"type\":\"user\",\"cwd\":\"/workspace\"}\n",
                true,
            );
            assert!(
                proj.apply_chunk(&chunk).is_err(),
                "must reject write through symlinked host project dir"
            );
            assert!(fs::read_dir(&outside).unwrap().next().is_none());
        }
    }

    #[test]
    fn external_host_edit_and_guest_truncation_create_conflict_forks_without_clobbering() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = project_dir_key(&ws_canon);
        let pdir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&pdir).unwrap();

        let sid = "33333333-3333-4333-8333-333333333333";
        let host_file = pdir.join(format!("{sid}.jsonl"));
        let base_line = format!("{{\"type\":\"user\",\"cwd\":\"{}\"}}\n", ws_canon.display());
        fs::write(&host_file, &base_line).unwrap();

        let state_dir = make_state_dir(tmp.path());
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: false,
        });
        let seed_len = proj.seed_items()[0].payload.len() as u64;

        // Simulate concurrent native Claude appending on the host!
        let native_append =
            format!("{base_line}{{\"type\":\"assistant\",\"text\":\"NATIVE_TURN\"}}\n");
        fs::write(&host_file, &native_append).unwrap();

        let guest_rel = format!(".claude/projects/-workspace/{sid}.jsonl");
        let guest_turn =
            b"{\"type\":\"assistant\",\"cwd\":\"/workspace\",\"text\":\"GUEST_TURN\"}\n";
        let chunk = make_chunk(
            "claude",
            SyncArtifactKind::Transcript,
            &guest_rel,
            1,
            seed_len,
            guest_turn,
            true,
        );
        let outcome = proj.apply_chunk(&chunk).unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork_path),
            durable: true,
            ..
        } = outcome
        else {
            panic!("expected durable fork ACK, got {outcome:?}");
        };

        assert_ne!(
            fork_path, host_file,
            "must write to independent conflict fork"
        );
        assert_eq!(
            fs::read_to_string(&host_file).unwrap(),
            native_append,
            "external native edit MUST remain intact"
        );
        let fork_content = fs::read_to_string(&fork_path).unwrap();
        assert!(
            fork_content.starts_with(&base_line),
            "external-append conflict fork MUST preserve pre-divergence conversation prefix"
        );
        assert!(fork_content.contains("GUEST_TURN"));
        assert!(!fork_content.contains("NATIVE_TURN"));

        // Now simulate TOTAL external truncation of `fork_path` -> shadow copy
        // MUST still preserve BOTH `base_line` AND `GUEST_TURN` in the new fork!
        fs::write(&fork_path, b"").unwrap();
        let guest_turn_2 = b"{\"type\":\"user\",\"cwd\":\"/workspace\",\"text\":\"AFTER_TRUNC\"}\n";
        let outcome2 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &guest_rel,
                1,
                seed_len + guest_turn.len() as u64,
                guest_turn_2,
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork_path_2),
            durable: true,
            ..
        } = outcome2
        else {
            panic!("expected second durable fork ACK");
        };
        let fork2_content = fs::read_to_string(&fork_path_2).unwrap();
        assert!(fork2_content.starts_with(&base_line));
        assert!(fork2_content.contains("GUEST_TURN"));
        assert!(fork2_content.contains("AFTER_TRUNC"));
    }

    #[test]
    fn owner_only_delta_never_materializes_lazy_compact_fork_and_overlap_retry_dedups() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws-owner");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = project_dir_key(&ws_canon);
        let pdir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&pdir).unwrap();

        let giant_sid = "66666666-6666-4666-8666-666666666666";
        let giant_file = pdir.join(format!("{giant_sid}.jsonl"));
        let giant_content = format!(
            "{{\"type\":\"user\",\"uuid\":\"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1\",\"sessionId\":\"{giant_sid}\",\"cwd\":\"{}\",\"timestamp\":\"2026-12-27T01:00:00Z\",\"message\":{{\"role\":\"user\",\"content\":\"hello\"}}}}\n\
             {{\"type\":\"api-request-blob\",\"sessionId\":\"{giant_sid}\",\"blob\":\"{}\"}}\n",
            ws_canon.display(),
            "Y".repeat(3000),
        );
        fs::write(&giant_file, &giant_content).unwrap();

        let mut tiny_cap_spec = ClaudeAdapter.session_store();
        tiny_cap_spec.same_sid_max_bytes = 2048;
        let state_dir = make_state_dir(tmp.path());
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: tiny_cap_spec,
            priority_resume_id: Some(giant_sid),
            skip_project_in: false,
        });
        let fork_sid = proj.remap_resume_session_id(giant_sid).unwrap().to_string();
        let fork_rel = format!(".claude/projects/-workspace/{fork_sid}.jsonl");
        let seed_len = proj.seed_items()[0].payload.len() as u64;

        // Owner-only append MUST NOT materialize a host fork file!
        let owner_only = format!(
            "{{\"type\":\"session-owner\",\"accountUuid\":\"acct-9\",\"sessionId\":\"{fork_sid}\"}}\n"
        );
        let ack = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &fork_rel,
                1,
                seed_len,
                owner_only.as_bytes(),
                true,
            ))
            .unwrap();
        assert!(matches!(
            ack,
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: None,
                ..
            }
        ));
        assert_eq!(
            fs::read_dir(&pdir).unwrap().count(),
            1,
            "owner-only guest activity MUST NOT pollute host with a compact fork file"
        );

        // Partial-overlap lost-ACK retry on a normal tracked session appends ONLY the new tail!
        let sid2 = "88888888-8888-4888-8888-888888888888";
        let rel2 = format!(".claude/projects/-workspace/{sid2}.jsonl");
        let turn1 = b"{\"type\":\"user\",\"cwd\":\"/workspace\",\"text\":\"T1\"}\n";
        let turn2 = b"{\"type\":\"assistant\",\"cwd\":\"/workspace\",\"text\":\"T2\"}\n";
        let mut proj2 = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });
        let r1 = proj2
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &rel2,
                1,
                0,
                turn1,
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(p2),
            ..
        } = r1
        else {
            panic!("expected ack");
        };
        let mut combined_retry = Vec::new();
        combined_retry.extend_from_slice(turn1);
        combined_retry.extend_from_slice(turn2);
        // Simulate retry starting at turn1's offset (after turn1 was committed, turn2 appended):
        let turn3 = b"{\"type\":\"user\",\"cwd\":\"/workspace\",\"text\":\"T3\"}\n";
        proj2
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &rel2,
                1,
                turn1.len() as u64,
                turn2,
                true,
            ))
            .unwrap();
        let mut overlap = Vec::new();
        overlap.extend_from_slice(turn2);
        overlap.extend_from_slice(turn3);
        proj2
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &rel2,
                1,
                turn1.len() as u64,
                &overlap,
                true,
            ))
            .unwrap();
        let final_txt = fs::read_to_string(&p2).unwrap();
        assert_eq!(final_txt.matches("\"T1\"").count(), 1);
        assert_eq!(final_txt.matches("\"T2\"").count(), 1);
        assert_eq!(final_txt.matches("\"T3\"").count(), 1);
    }

    #[test]
    fn codex_and_grok_roundtrip_translate_workspace_and_local_provider() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws-cg");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let state_dir = make_state_dir(tmp.path());

        // 1. Codex brand-new guest rollout translates `model_provider: "local"` -> `"openai"`
        //    and `payload.cwd: "/workspace"` -> host workspace.
        let mut codex_proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "codex",
            store_spec: CodexAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: false,
        });
        let rollout_rel = ".codex/sessions/2026/12/27/rollout-2026-12-27T09-00-00-44444444-4444-4444-8444-444444444444.jsonl";
        let rollout_bytes = b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"44444444-4444-4444-8444-444444444444\",\"cwd\":\"/workspace\",\"model_provider\":\"local\"}}\n";
        let out = codex_proj
            .apply_chunk(&make_chunk(
                "codex",
                SyncArtifactKind::Transcript,
                rollout_rel,
                1,
                0,
                rollout_bytes,
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(codex_host),
            durable: true,
            ..
        } = out
        else {
            panic!("expected codex ack");
        };
        let codex_txt = fs::read_to_string(&codex_host).unwrap();
        assert!(codex_txt.contains("\"model_provider\":\"openai\""));
        assert!(codex_txt.contains(&format!("\"cwd\":\"{}\"", ws_canon.display())));

        // 2. Grok `updates.jsonl` + `summary.json` map `%2Fworkspace` -> host group cleanly.
        let mut grok_proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: false,
        });
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let grok_rel = format!(".grok/sessions/{guest_group}/sess-g1/summary.json");
        let grok_out = grok_proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &grok_rel,
                1,
                0,
                b"{\"cwd\":\"/workspace\",\"title\":\"hello\"}",
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(grok_host),
            durable: true,
            ..
        } = grok_out
        else {
            panic!("expected grok ack");
        };
        assert!(grok_host.to_string_lossy().contains(&host_group));
        assert!(
            fs::read_to_string(&grok_host)
                .unwrap()
                .contains(&ws_canon.display().to_string())
        );
    }

    #[test]
    fn giant_claude_session_caches_compact_fork_lazily_and_materializes_only_on_write() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws-giant");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = project_dir_key(&ws_canon);
        let pdir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&pdir).unwrap();

        let giant_sid = "55555555-5555-4555-8555-555555555555";
        let giant_file = pdir.join(format!("{giant_sid}.jsonl"));
        let u1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
        let a1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2";
        let giant_content = format!(
            "{{\"type\":\"user\",\"uuid\":\"{u1}\",\"sessionId\":\"{giant_sid}\",\"cwd\":\"{}\",\"timestamp\":\"2026-12-27T01:00:00Z\",\"message\":{{\"role\":\"user\",\"content\":\"remember giant codeword TITAN_9000\"}}}}\n\
             {{\"type\":\"assistant\",\"uuid\":\"{a1}\",\"parentUuid\":\"{u1}\",\"sessionId\":\"{giant_sid}\",\"cwd\":\"{}\",\"timestamp\":\"2026-12-27T01:00:01Z\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"Understood TITAN_9000\"}}]}}}}\n\
             {{\"type\":\"api-request-blob\",\"sessionId\":\"{giant_sid}\",\"blob\":\"{}\"}}\n",
            ws_canon.display(),
            ws_canon.display(),
            "X".repeat(3000),
        );
        fs::write(&giant_file, &giant_content).unwrap();

        let mut tiny_cap_spec = ClaudeAdapter.session_store();
        tiny_cap_spec.same_sid_max_bytes = 2048;
        let state_dir = make_state_dir(tmp.path());

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: tiny_cap_spec,
            priority_resume_id: Some(giant_sid),
            skip_project_in: false,
        });

        assert_eq!(proj.seed_items().len(), 1);
        let fork_sid = proj
            .remap_resume_session_id(giant_sid)
            .expect("giant sid must map to compact fork sid")
            .to_string();
        assert_ne!(fork_sid, giant_sid);
        assert_eq!(proj.seed_items()[0].guest_session_id, fork_sid);

        // Opening the workspace MUST NOT write any duplicate fork file into host `~/.claude/projects/`!
        let files_before: Vec<_> = fs::read_dir(&pdir).unwrap().flatten().collect();
        assert_eq!(
            files_before.len(),
            1,
            "no host fork created on read-only open"
        );

        // Now simulate guest resuming the compact fork and appending a new turn!
        let fork_rel = format!(".claude/projects/-workspace/{fork_sid}.jsonl");
        let seed_len = proj.seed_items()[0].payload.len() as u64;
        let new_turn = format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"{fork_sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"assistant\",\"content\":\"CONTINUED_AFTER_COMPACT\"}}}}\n"
        );
        let ack = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &fork_rel,
                1,
                seed_len,
                new_turn.as_bytes(),
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork_host_path),
            durable: true,
            ..
        } = ack
        else {
            panic!("expected materialized fork ACK");
        };

        assert_ne!(fork_host_path, giant_file);
        assert_eq!(
            fs::read_to_string(&giant_file).unwrap(),
            giant_content,
            "original giant host session MUST remain 100% untouched"
        );
        let materialized = fs::read_to_string(&fork_host_path).unwrap();
        assert!(materialized.contains("TITAN_9000"));
        assert!(materialized.contains("CONTINUED_AFTER_COMPACT"));
        assert!(materialized.contains(&format!("\"cwd\":\"{}\"", ws_canon.display())));

        // Launch 2: materialized fork already exists on host -> MUST NOT emit duplicate
        // seed or overwrite the DirectSameSid tracker, and MUST still remap `giant_sid -> fork_sid`!
        let proj2 = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: tiny_cap_spec,
            priority_resume_id: Some(giant_sid),
            skip_project_in: false,
        });
        assert_eq!(
            proj2.seed_items().len(),
            1,
            "second launch must project ONLY the materialized fork once"
        );
        assert_eq!(proj2.seed_items()[0].guest_session_id, fork_sid);
        assert_eq!(
            proj2.remap_resume_session_id(giant_sid),
            Some(fork_sid.as_str())
        );
    }

    #[test]
    fn codex_collision_fork_shadow_preserves_full_history_after_external_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("proj-codex");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        // Pre-create an existing host rollout at the colliding filename.
        let date_dir = home.join(".codex/sessions/2026/12/27");
        fs::create_dir_all(&date_dir).unwrap();
        let orig_sid = "019c0000-0000-7000-8000-000000000111";
        let filename = format!("rollout-2026-12-27T10-00-00-{orig_sid}.jsonl");
        let colliding_path = date_dir.join(&filename);
        fs::write(
            &colliding_path,
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"existing\"}}\n",
        )
        .unwrap();

        let adapter = crate::agent_adapter::AgentRegistry::builtin()
            .resolve("codex")
            .unwrap();
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "codex",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let rel = format!(".codex/sessions/2026/12/27/{filename}");
        let turn1 = format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{orig_sid}\",\"cwd\":\"/workspace\",\"model_provider\":\"local\"}}}}\n\
             {{\"type\":\"response_item\",\"payload\":{{\"role\":\"user\",\"content\":\"COLLISION_TURN_1_TOKEN\"}}}}\n"
        );
        let ack1 = proj
            .apply_chunk(&make_chunk(
                "codex",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                0,
                turn1.as_bytes(),
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork1_path),
            durable: true,
            ..
        } = ack1
        else {
            panic!("expected collision fork ACK");
        };
        assert_ne!(fork1_path, colliding_path);

        // Append turn 2 to the collision fork.
        let turn2 = "{\"type\":\"response_item\",\"payload\":{\"role\":\"assistant\",\"content\":\"COLLISION_TURN_2_TOKEN\"}}\n";
        let ack2 = proj
            .apply_chunk(&make_chunk(
                "codex",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                turn1.len() as u64,
                turn2.as_bytes(),
                true,
            ))
            .unwrap();
        assert!(matches!(
            ack2,
            ProjectionApplyOutcome::Ack { durable: true, .. }
        ));

        // Externally truncate the collision fork file to 0 bytes!
        fs::write(&fork1_path, b"").unwrap();

        // Turn 3 triggers a conflict fork whose shadow MUST pass SHA-256 verification
        // and preserve BOTH Turn 1 and Turn 2!
        let turn3 = "{\"type\":\"response_item\",\"payload\":{\"role\":\"user\",\"content\":\"COLLISION_TURN_3_TOKEN\"}}\n";
        let ack3 = proj
            .apply_chunk(&make_chunk(
                "codex",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                (turn1.len() + turn2.len()) as u64,
                turn3.as_bytes(),
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork2_path),
            durable: true,
            ..
        } = ack3
        else {
            panic!("expected post-truncation fork ACK");
        };
        assert_ne!(fork2_path, fork1_path);
        let recovered = fs::read_to_string(&fork2_path).unwrap();
        assert!(
            recovered.contains("COLLISION_TURN_1_TOKEN"),
            "turn 1 MUST survive external truncation of a Codex collision fork: {recovered}"
        );
        assert!(
            recovered.contains("COLLISION_TURN_2_TOKEN"),
            "turn 2 MUST survive external truncation of a Codex collision fork: {recovered}"
        );
        assert!(recovered.contains("COLLISION_TURN_3_TOKEN"));
    }

    #[cfg(unix)]
    #[test]
    fn dir_sync_failure_retry_completes_on_original_file_without_duplicate_fork() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("proj-sync-retry");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        let adapter = crate::agent_adapter::AgentRegistry::builtin()
            .resolve("claude")
            .unwrap();
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let sid = "33333333-3333-4333-8333-333333333333";
        let rel = format!(".claude/projects/-workspace/{sid}.jsonl");
        let turn1 = format!(
            "{{\"type\":\"user\",\"sessionId\":\"{sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"user\",\"content\":\"DIR_SYNC_RETRY_TURN1\"}}}}\n"
        );
        let chunk = make_chunk(
            "claude",
            SyncArtifactKind::Transcript,
            &rel,
            1,
            0,
            turn1.as_bytes(),
            true,
        );

        // Attempt 1: inject one-shot parent-directory fsync failure scoped to THIS test dir!
        let project_dir = home
            .join(".claude")
            .join("projects")
            .join(project_dir_key(&ws_canon));
        crate::cage_fs::inject_next_dir_sync_failure_for_dir(&project_dir);
        let err = proj
            .apply_chunk(&chunk)
            .expect_err("parent dir sync failure MUST withhold durable ACK");
        assert!(err.to_string().contains("fsync"), "unexpected err: {err}");

        // Attempt 2: guest retries exact immutable batch -> MUST verify on-disk bytes,
        // retry parent sync, and succeed on the ORIGINAL path with ZERO duplicate fork!
        let ack = proj.apply_chunk(&chunk).expect("retry must succeed");
        let ProjectionApplyOutcome::Ack {
            host_path: Some(committed_path),
            durable: true,
            ..
        } = ack
        else {
            panic!("expected durable Ack on retry");
        };
        assert_eq!(
            committed_path.file_name().and_then(|n| n.to_str()),
            Some(format!("{sid}.jsonl").as_str()),
            "retry after dir-sync failure MUST commit on original filename without forking"
        );
        let jsonl_files: Vec<_> = fs::read_dir(&project_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".jsonl"))
            .collect();
        assert_eq!(
            jsonl_files.len(),
            1,
            "directory MUST contain exactly 1 transcript file (zero duplicate fork): {jsonl_files:?}"
        );

        // Collision fork + dir-sync failure retry (Codex): MUST NOT create a second fork!
        let codex_dir = home.join(".codex/sessions/2026/12/27");
        fs::create_dir_all(&codex_dir).unwrap();
        let collide_sid = "019c0000-0000-7000-8000-000000000999";
        let collide_name = format!("rollout-2026-12-27T12-00-00-{collide_sid}.jsonl");
        fs::write(
            codex_dir.join(&collide_name),
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"preexisting\"}}\n",
        )
        .unwrap();
        let codex_adapter = crate::agent_adapter::AgentRegistry::builtin()
            .resolve("codex")
            .unwrap();
        let mut codex_proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "codex",
            store_spec: codex_adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });
        let codex_rel = format!(".codex/sessions/2026/12/27/{collide_name}");
        let codex_turn = format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{collide_sid}\",\"cwd\":\"/workspace\",\"model_provider\":\"local\"}}}}\n\
             {{\"type\":\"response_item\",\"payload\":{{\"role\":\"user\",\"content\":\"FORK_DIR_SYNC_RETRY\"}}}}\n"
        );
        let codex_chunk = make_chunk(
            "codex",
            SyncArtifactKind::Transcript,
            &codex_rel,
            1,
            0,
            codex_turn.as_bytes(),
            true,
        );
        crate::cage_fs::inject_next_dir_sync_failure_for_dir(&codex_dir);
        let fork_err = codex_proj
            .apply_chunk(&codex_chunk)
            .expect_err("dir sync failure on collision fork MUST withhold ACK");
        assert!(fork_err.to_string().contains("fsync"));
        let fork_ack = codex_proj
            .apply_chunk(&codex_chunk)
            .expect("retry on collision fork MUST succeed without duplicating fork");
        assert!(matches!(
            fork_ack,
            ProjectionApplyOutcome::Ack { durable: true, .. }
        ));
        let codex_files: Vec<_> = fs::read_dir(&codex_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".jsonl"))
            .collect();
        assert_eq!(
            codex_files.len(),
            2,
            "must have ONLY original colliding file + 1 single fork (zero duplicate fork): {codex_files:?}"
        );

        // External-edit conflict fork + dir-sync failure + original file restored
        // to exact prior identity before retry: MUST complete the already-created
        // conflict fork instead of falling into normal append on the original file!
        let ext_ws = tmp.path().join("proj-ext-restore");
        fs::create_dir_all(&ext_ws).unwrap();
        let ext_ws_canon = fs::canonicalize(&ext_ws).unwrap();
        let ext_proj_dir = home
            .join(".claude")
            .join("projects")
            .join(project_dir_key(&ext_ws_canon));
        fs::create_dir_all(&ext_proj_dir).unwrap();
        let ext_sid = "44444444-4444-4444-8444-444444444444";
        let ext_orig_path = ext_proj_dir.join(format!("{ext_sid}.jsonl"));
        let ext_orig_bytes = format!(
            "{{\"type\":\"user\",\"sessionId\":\"{ext_sid}\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"EXT_ORIG_TURN\"}}}}\n",
            ext_ws_canon.display()
        );
        fs::write(&ext_orig_path, &ext_orig_bytes).unwrap();
        let orig_mtime = fs::metadata(&ext_orig_path).unwrap().modified().unwrap();

        let mut ext_proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ext_ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: Some(ext_sid),
            skip_project_in: false,
        });
        assert_eq!(ext_proj.seed_items().len(), 1);
        let seed_len = ext_proj.seed_items()[0].payload.len() as u64;
        let ext_rel = format!(".claude/projects/-workspace/{ext_sid}.jsonl");

        // 1. Externally mutate original file to trigger conflict fork.
        fs::write(
            &ext_orig_path,
            format!("{ext_orig_bytes}{{\"type\":\"user\",\"content\":\"EXT_MUTATION\"}}\n"),
        )
        .unwrap();

        // 2. Inject dir-sync failure during conflict fork creation.
        crate::cage_fs::inject_next_dir_sync_failure_for_dir(&ext_proj_dir);
        let turn2 = format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"{ext_sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"assistant\",\"content\":\"GUEST_TURN_2_CONFLICT\"}}}}\n"
        );
        let ext_chunk = make_chunk(
            "claude",
            SyncArtifactKind::Transcript,
            &ext_rel,
            1,
            seed_len,
            turn2.as_bytes(),
            true,
        );
        let ext_err = ext_proj
            .apply_chunk(&ext_chunk)
            .expect_err("dir sync failure on conflict fork MUST withhold ACK");
        assert!(ext_err.to_string().contains("fsync"));

        // 3. Restore original file back to its EXACT original bytes (same inode + content!).
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&ext_orig_path)
                .unwrap();
            f.write_all(ext_orig_bytes.as_bytes()).unwrap();
            f.set_times(fs::FileTimes::new().set_modified(orig_mtime))
                .unwrap();
        }

        // 4. Retry immutable batch -> MUST complete the pending conflict fork,
        //    leaving original file untouched (no duplicate turn) and zero extra fork!
        let ext_ack = ext_proj
            .apply_chunk(&ext_chunk)
            .expect("retry must complete pending conflict fork");
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork_path),
            durable: true,
            ..
        } = ext_ack
        else {
            panic!("expected durable Ack for resumed conflict fork");
        };
        assert_ne!(
            fork_path, ext_orig_path,
            "retry MUST complete the already-created conflict fork instead of appending to restored original"
        );
        assert_eq!(
            fs::read_to_string(&ext_orig_path).unwrap(),
            ext_orig_bytes,
            "restored original file MUST NOT receive a duplicate turn append"
        );
        let ext_files: Vec<_> = fs::read_dir(&ext_proj_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".jsonl"))
            .collect();
        assert_eq!(
            ext_files.len(),
            2,
            "must have ONLY original file + 1 single conflict fork: {ext_files:?}"
        );
    }

    #[test]
    fn claude_non_priority_background_4mib_compact_preserves_most_recent_and_explicit_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = project_dir_key(&ws_canon);
        let proj_dir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&proj_dir).unwrap();

        // Helper writing a valid Claude JSONL transcript of ~5 MiB (between 4 MiB and 16 MiB)
        // with bulky tool output so compaction shrinks it well below 4 MiB.
        let write_claude_transcript = |sid: &str, size_target: usize, age_secs: u64| -> PathBuf {
            let path = proj_dir.join(format!("{sid}.jsonl"));
            let mut content = String::new();
            let ws_str = ws_canon.display().to_string();
            let u1 = serde_json::to_string(&serde_json::json!({
                "type": "user",
                "uuid": format!("u1-{sid}"),
                "parentUuid": Value::Null,
                "sessionId": sid,
                "cwd": ws_str,
                "timestamp": "2026-12-28T00:00:01.000Z",
                "message": { "role": "user", "content": format!("Analyze {sid}") }
            }))
            .unwrap();
            content.push_str(&u1);
            content.push('\n');
            let mut idx = 0usize;
            while content.len() < size_target {
                idx += 1;
                let pad = "x".repeat(8000);
                let a = serde_json::to_string(&serde_json::json!({
                    "type": "assistant",
                    "uuid": format!("a{idx}-{sid}"),
                    "parentUuid": format!("u1-{sid}"),
                    "sessionId": sid,
                    "cwd": ws_str,
                    "timestamp": "2026-12-28T00:00:02.000Z",
                    "message": {
                        "role": "assistant",
                        "content": [
                            { "type": "text", "text": format!("turn {idx}") },
                            { "type": "tool_use", "id": format!("tu_{idx}"), "name": "Read", "input": { "path": "/tmp/a" } }
                        ]
                    }
                }))
                .unwrap();
                let tr = serde_json::to_string(&serde_json::json!({
                    "type": "user",
                    "uuid": format!("tr{idx}-{sid}"),
                    "parentUuid": format!("a{idx}-{sid}"),
                    "sessionId": sid,
                    "cwd": ws_str,
                    "timestamp": "2026-12-28T00:00:03.000Z",
                    "message": {
                        "role": "user",
                        "content": [
                            { "type": "tool_result", "tool_use_id": format!("tu_{idx}"), "content": pad }
                        ]
                    }
                }))
                .unwrap();
                content.push_str(&a);
                content.push('\n');
                content.push_str(&tr);
                content.push('\n');
            }
            fs::write(&path, content.as_bytes()).unwrap();
            let mtime = SystemTime::now() - std::time::Duration::from_secs(age_secs);
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(mtime))
                .unwrap();
            path
        };

        let five_mib = (NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES as usize) + (1024 * 1024);
        let newest_sid = "11111111-1111-4111-8111-111111111111";
        let bg_large_sid = "22222222-2222-4222-8222-222222222222";
        let explicit_sid = "33333333-3333-4333-8333-333333333333";
        let bg_small_sid = "44444444-4444-4444-8444-444444444444";

        let _p_newest = write_claude_transcript(newest_sid, five_mib, 10);
        let _p_bg_large = write_claude_transcript(bg_large_sid, five_mib, 120);
        let _p_explicit = write_claude_transcript(explicit_sid, five_mib, 600);
        let _p_bg_small = write_claude_transcript(bg_small_sid, 4096, 900);

        let adapter = crate::agent_adapter::ClaudeAdapter;
        let proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: Some(explicit_sid),
            skip_project_in: false,
        });

        let by_source: BTreeMap<&str, &ProjectedSeedFile> = proj
            .seed_items()
            .iter()
            .map(|s| (s.source_session_id.as_str(), s))
            .collect();
        assert_eq!(by_source.len(), 4);

        // 1. Explicitly requested `--resume <sid>` (5 MiB) retains full direct same-SID fidelity.
        let exp = by_source[explicit_sid];
        assert_eq!(exp.guest_session_id, explicit_sid);
        assert!(exp.payload.len() as u64 > NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES);

        // 2. Single most recent session (5 MiB) ALSO retains full direct same-SID fidelity.
        let newest = by_source[newest_sid];
        assert_eq!(newest.guest_session_id, newest_sid);
        assert!(newest.payload.len() as u64 > NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES);

        // 3. Non-priority background session >4 MiB is lazily compacted under 4 MiB without
        //    materializing a new file on the host.
        let bg_big = by_source[bg_large_sid];
        assert_ne!(
            bg_big.guest_session_id, bg_large_sid,
            "non-priority background Claude session >4 MiB must use lazy compact fork"
        );
        assert!(
            (bg_big.payload.len() as u64) <= NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES,
            "compacted background session must fit within 4 MiB cap (got {} bytes)",
            bg_big.payload.len()
        );
        assert!(
            !proj_dir
                .join(format!("{}.jsonl", bg_big.guest_session_id))
                .exists(),
            "lazy compact fork must not write to host native store until modified"
        );

        // 4. Small non-priority background session (<=4 MiB) remains DirectSameSid.
        let bg_small = by_source[bg_small_sid];
        assert_eq!(bg_small.guest_session_id, bg_small_sid);

        // 5. Regression: even if the 4 MiB background fork was materialized earlier on
        //    host and the original session later grew with new turns past `same_sid_max_bytes`,
        //    explicit `--resume <bg_large_sid>` MUST use the full `"claude"` fork namespace
        //    (never silently selecting the stale `"claude-bg"` fork and dropping newer turns).
        let bg_fork_sid = bg_big.guest_session_id.clone();
        assert_eq!(
            bg_fork_sid,
            deterministic_compact_fork_uuid("claude-bg", bg_large_sid)
        );
        let stale_bg_line = serde_json::to_string(&serde_json::json!({
            "type": "user",
            "uuid": "stale-bg-1",
            "parentUuid": Value::Null,
            "sessionId": bg_fork_sid,
            "cwd": ws_canon.display().to_string(),
            "timestamp": "2026-12-28T00:00:01.000Z",
            "message": { "role": "user", "content": "STALE_BG_FORK_ONLY" }
        }))
        .unwrap();
        fs::write(
            proj_dir.join(format!("{bg_fork_sid}.jsonl")),
            format!("{stale_bg_line}\n"),
        )
        .unwrap();

        let fresh_turn_line = serde_json::to_string(&serde_json::json!({
            "type": "user",
            "uuid": "fresh-after-bg",
            "parentUuid": Value::Null,
            "sessionId": bg_large_sid,
            "cwd": ws_canon.display().to_string(),
            "timestamp": "2026-12-28T00:05:00.000Z",
            "message": { "role": "user", "content": "FRESH_TURN_AFTER_BG_FORK" }
        }))
        .unwrap();
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(proj_dir.join(format!("{bg_large_sid}.jsonl")))
                .unwrap();
            writeln!(f, "{fresh_turn_line}").unwrap();
        }

        let mut tighter_full_spec = adapter.session_store();
        tighter_full_spec.same_sid_max_bytes = 4_500_000;
        let explicit_proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: tighter_full_spec,
            priority_resume_id: Some(bg_large_sid),
            skip_project_in: false,
        });
        let explicit_remapped = explicit_proj
            .remap_resume_session_id(bg_large_sid)
            .expect("explicit oversized resume must map to full compact fork");
        assert_eq!(
            explicit_remapped,
            deterministic_compact_fork_uuid("claude", bg_large_sid)
        );
        assert_ne!(
            explicit_remapped, bg_fork_sid,
            "explicit resume MUST NOT reuse stale background fork UUID"
        );
        let explicit_seed = explicit_proj
            .seed_items()
            .iter()
            .find(|s| s.guest_session_id == explicit_remapped)
            .expect("explicit compact fork seed must be projected");
        let explicit_text = String::from_utf8(explicit_seed.payload.clone()).unwrap();
        assert!(
            explicit_text.contains("FRESH_TURN_AFTER_BG_FORK"),
            "explicit compact fork must include turns added after background fork materialization"
        );
        assert!(!explicit_text.contains("STALE_BG_FORK_ONLY"));
    }

    #[test]
    fn claude_compact_fork_trims_turns_without_orphaning_tool_results() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = project_dir_key(&ws_canon);
        let proj_dir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&proj_dir).unwrap();

        let sid = "55555555-5555-4555-8555-555555555555";
        let path = proj_dir.join(format!("{sid}.jsonl"));
        let ws_str = ws_canon.display().to_string();
        let mut lines = Vec::new();
        for turn in 1..=20 {
            let u = serde_json::to_string(&serde_json::json!({
                "type": "user",
                "uuid": format!("u-{turn}"),
                "parentUuid": Value::Null,
                "sessionId": sid,
                "cwd": ws_str,
                "timestamp": "2026-12-28T00:00:01.000Z",
                "message": { "role": "user", "content": format!("Question {turn}: {}", "q".repeat(120)) }
            }))
            .unwrap();
            let a = serde_json::to_string(&serde_json::json!({
                "type": "assistant",
                "uuid": format!("a-{turn}"),
                "parentUuid": format!("u-{turn}"),
                "sessionId": sid,
                "cwd": ws_str,
                "timestamp": "2026-12-28T00:00:02.000Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": format!("Calling tool {turn}") },
                        { "type": "tool_use", "id": format!("call_{turn}"), "name": "Read", "input": { "p": format!("/tmp/{turn}") } }
                    ]
                }
            }))
            .unwrap();
            let tr = serde_json::to_string(&serde_json::json!({
                "type": "user",
                "uuid": format!("tr-{turn}"),
                "parentUuid": format!("a-{turn}"),
                "sessionId": sid,
                "cwd": ws_str,
                "timestamp": "2026-12-28T00:00:03.000Z",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": format!("call_{turn}"),
                            "content": [
                                { "type": "text", "text": format!("STRUCTURED_MCP_RESULT_{turn}: {}", "r".repeat(200)) }
                            ]
                        }
                    ]
                }
            }))
            .unwrap();
            lines.push(u);
            lines.push(a);
            lines.push(tr);
        }
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let adapter = crate::agent_adapter::ClaudeAdapter;
        let mut tiny_cap_spec = adapter.session_store();
        tiny_cap_spec.same_sid_max_bytes = 6000;

        let proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: tiny_cap_spec,
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });
        assert_eq!(proj.seed_items().len(), 1);
        let compact = &proj.seed_items()[0];
        assert!(compact.payload.len() <= 6000);

        // Verify ZERO orphaned `tool_result` blocks AND structured array tool results survived!
        let mut seen_tool_uses: BTreeSet<String> = BTreeSet::new();
        let mut saw_structured_result = false;
        let text = String::from_utf8(compact.payload.clone()).unwrap();
        for raw_line in text.lines() {
            let v: Value = serde_json::from_str(raw_line).expect("valid compacted JSONL line");
            if let Some(arr) = v
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_array())
            {
                for block in arr {
                    match block.get("type").and_then(Value::as_str) {
                        Some("tool_use") => {
                            if let Some(id) = block.get("id").and_then(Value::as_str) {
                                seen_tool_uses.insert(id.to_string());
                            }
                        }
                        Some("tool_result") => {
                            let id = block
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .expect("tool_use_id");
                            assert!(
                                seen_tool_uses.contains(id),
                                "compacted JSONL MUST NEVER contain an orphaned tool_result `{id}`"
                            );
                            if block
                                .get("content")
                                .and_then(Value::as_str)
                                .is_some_and(|s| s.contains("STRUCTURED_MCP_RESULT_"))
                            {
                                saw_structured_result = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(
            saw_structured_result,
            "structured array-valued tool_result.content MUST be preserved during compaction"
        );
    }

    #[test]
    fn p0_01_claude_attachment_extension_replaces_atomically_and_rejects_dir_sync_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        let adapter = crate::agent_adapter::ClaudeAdapter;
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let sid = "11111111-2222-3333-4444-555555555555";
        let rel = format!(".claude/projects/-workspace/{sid}/tool-results/call_01.txt");

        // 1. Initial write of `A` creates the managed attachment durably.
        let ack1 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Attachment,
                &rel,
                1,
                0,
                b"A",
                true,
            ))
            .expect("initial attachment write");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(dest_path),
            ..
        } = ack1
        else {
            panic!("expected durable ACK for initial attachment: {ack1:?}");
        };
        assert_eq!(fs::read(&dest_path).unwrap(), b"A");

        // 2. Same managed attachment updated from `A` -> `AB` MUST atomically replace
        //    on disk (never silently return `durable: true` while leaving stale `A`!).
        let ack2 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Attachment,
                &rel,
                2,
                0,
                b"AB",
                true,
            ))
            .expect("extended attachment write");
        assert!(matches!(
            ack2,
            ProjectionApplyOutcome::Ack { durable: true, .. }
        ));
        assert_eq!(
            fs::read(&dest_path).unwrap(),
            b"AB",
            "extended attachment MUST overwrite stale `A` with `AB`"
        );

        // 3. Directory sync failure MUST NOT be swallowed as `durable: true`!
        let parent_dir = dest_path.parent().unwrap().to_path_buf();
        crate::cage_fs::inject_next_dir_sync_failure_for_dir(&parent_dir);
        let err3 = proj.apply_chunk(&make_chunk(
            "claude",
            SyncArtifactKind::Attachment,
            &rel,
            3,
            0,
            b"ABC",
            true,
        ));
        assert!(
            err3.is_err(),
            "dir-sync failure on attachment MUST return Err (durable=false), got {err3:?}"
        );

        // Retrying gen=3 succeeds cleanly and confirms `ABC` durably.
        let ack3 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Attachment,
                &rel,
                3,
                0,
                b"ABC",
                true,
            ))
            .expect("retry after dir-sync failure");
        assert!(matches!(
            ack3,
            ProjectionApplyOutcome::Ack { durable: true, .. }
        ));
        assert_eq!(fs::read(&dest_path).unwrap(), b"ABC");

        // 4. Unmanaged pre-existing host attachment with different content MUST fork
        //    rather than silently overwriting or returning durable=true for wrong bytes.
        let external_rel = format!(".claude/projects/-workspace/{sid}/tool-results/call_ext.txt");
        let external_path = parent_dir.join("call_ext.txt");
        fs::write(&external_path, b"HOST_ORIGINAL").unwrap();
        let ack_ext = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Attachment,
                &external_rel,
                1,
                0,
                b"GUEST_DIFFERENT",
                true,
            ))
            .expect("conflicting pre-existing attachment forks cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(forked_att_path),
            ..
        } = ack_ext
        else {
            panic!("expected forked attachment ACK: {ack_ext:?}");
        };
        assert_ne!(forked_att_path, external_path);
        assert_eq!(fs::read(&external_path).unwrap(), b"HOST_ORIGINAL");
        assert_eq!(fs::read(&forked_att_path).unwrap(), b"GUEST_DIFFERENT");

        // 5. P0-01 duplicate `(generation, end_offset)` retry MUST still verify
        //    on-disk content under lock: if another writer overwrote `ABC` -> `A`
        //    or deleted the file after ACK loss, retry MUST NOT blindly ACK stale `A`!
        fs::write(&dest_path, b"A").unwrap();
        let dup_retry = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Attachment,
                &rel,
                3,
                0,
                b"ABC",
                true,
            ))
            .expect("duplicate retry after external overwrite must preserve ABC via fork");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(dup_fork_path),
            ..
        } = dup_retry
        else {
            panic!("expected forked ACK on externally modified duplicate retry: {dup_retry:?}");
        };
        assert_ne!(dup_fork_path, dest_path);
        assert_eq!(fs::read(&dest_path).unwrap(), b"A");
        assert_eq!(fs::read(&dup_fork_path).unwrap(), b"ABC");

        // 6. P0-01 nonzero `start_offset` on Attachment MUST be rejected fail-closed!
        let partial_err = proj.apply_chunk(&make_chunk(
            "claude",
            SyncArtifactKind::Attachment,
            &rel,
            4,
            1,
            b"TAIL",
            true,
        ));
        assert!(
            partial_err.is_err(),
            "attachment chunk with nonzero start_offset MUST be rejected, got {partial_err:?}"
        );
    }

    #[test]
    fn p1_01_grok_summary_before_updates_forks_without_overwriting_host_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));

        let orig_sid = "grok-sess-meta-first";
        let existing_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        fs::create_dir_all(&existing_dir).unwrap();
        fs::write(
            existing_dir.join("summary.json"),
            r#"{"id":"grok-sess-meta-first","title":"HOST_ORIGINAL_TITLE"}"#,
        )
        .unwrap();
        fs::write(existing_dir.join("updates.jsonl"), "{\"host\":true}\n").unwrap();

        let adapter = crate::agent_adapter::GrokAdapter;
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let rel_summary = format!(".grok/sessions/{guest_group}/{orig_sid}/summary.json");
        let rel_updates = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");

        // Send summary.json FIRST (lexical sort order from legacy guestd)!
        let ack_s = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &rel_summary,
                1,
                0,
                format!(
                    "{{\"id\":\"{orig_sid}\",\"title\":\"GUEST_COLLISION_TITLE\",\"cwd\":\"/workspace\"}}"
                )
                .as_bytes(),
                true,
            ))
            .expect("summary-first collision must fork cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork_summary_path),
            ..
        } = ack_s
        else {
            panic!("expected summary fork ACK");
        };
        assert_ne!(fork_summary_path, existing_dir.join("summary.json"));
        // Host's original summary.json MUST stay 100% untouched!
        assert!(
            fs::read_to_string(existing_dir.join("summary.json"))
                .unwrap()
                .contains("HOST_ORIGINAL_TITLE")
        );

        // Subsequent updates.jsonl MUST land in the EXACT same fork directory!
        let ack_u = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &rel_updates,
                1,
                0,
                b"{\"type\":\"message\",\"text\":\"guest\"}\n",
                true,
            ))
            .expect("updates.jsonl follows summary fork");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork_updates_path),
            ..
        } = ack_u
        else {
            panic!("expected updates fork ACK");
        };
        assert_eq!(
            fork_updates_path.parent(),
            fork_summary_path.parent(),
            "summary.json and updates.jsonl from colliding guest session must share one fork dir"
        );
    }

    #[test]
    fn p1_24_jsonl_append_inserts_missing_newline_and_rejects_corrupt_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_file = tmp.path().join("ok.jsonl");
        let existing = br#"{"type":"user","text":"hello"}"#;
        fs::write(&ok_file, existing).unwrap();

        let prepared = prepare_jsonl_append_bytes(
            &ok_file,
            existing.len() as u64,
            b"{\"type\":\"assistant\"}\n",
        )
        .expect("complete unterminated JSON line should receive prepended newline");
        assert_eq!(prepared.as_ref(), b"\n{\"type\":\"assistant\"}\n");

        let corrupt_file = tmp.path().join("corrupt.jsonl");
        let bad = br#"{"type":"user","text":"truncated"#;
        fs::write(&corrupt_file, bad).unwrap();
        let err = prepare_jsonl_append_bytes(
            &corrupt_file,
            bad.len() as u64,
            b"{\"type\":\"assistant\"}\n",
        );
        assert!(
            err.is_err(),
            "incomplete/corrupt JSON tail MUST fail closed instead of concatenating `}}{{`"
        );
    }

    #[test]
    fn p1_25_claude_conflict_fork_rewrites_session_id_and_routes_sidecars() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let host_bucket = project_dir_key(&ws_canon);
        let proj_dir = home.join(".claude/projects").join(&host_bucket);
        fs::create_dir_all(&proj_dir).unwrap();

        let orig_sid = "aaaa1111-bbbb-cccc-dddd-eeeeeeee0001";
        let colliding = proj_dir.join(format!("{orig_sid}.jsonl"));
        fs::write(
            &colliding,
            format!(
                "{{\"type\":\"user\",\"sessionId\":\"{orig_sid}\",\"text\":\"host-existing\"}}\n"
            ),
        )
        .unwrap();

        let adapter = crate::agent_adapter::ClaudeAdapter;
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let rel = format!(".claude/projects/-workspace/{orig_sid}.jsonl");
        let turn1 = format!(
            "{{\"type\":\"user\",\"sessionId\":\"{orig_sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"user\",\"content\":\"hi\"}}}}\n"
        );
        let ack1 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                0,
                turn1.as_bytes(),
                true,
            ))
            .expect("conflict fork create");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork_path),
            ..
        } = ack1
        else {
            panic!("expected fork ACK: {ack1:?}");
        };
        assert_ne!(fork_path, colliding);
        let fork_sid = fork_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap()
            .to_string();
        assert_ne!(fork_sid, orig_sid);

        // Subsequent turn also rewrites sessionId to `fork_sid`.
        let turn2 = format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"{orig_sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"assistant\",\"content\":\"yo\"}}}}\n"
        );
        proj.apply_chunk(&make_chunk(
            "claude",
            SyncArtifactKind::Transcript,
            &rel,
            1,
            turn1.len() as u64,
            turn2.as_bytes(),
            true,
        ))
        .expect("fork append");

        let content = fs::read_to_string(&fork_path).unwrap();
        let lines: Vec<Value> = content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            assert_eq!(
                line["sessionId"].as_str(),
                Some(fork_sid.as_str()),
                "forked Claude transcript lines MUST rewrite sessionId to fork UUID"
            );
        }

        // Attachment under original SID routes under `fork_sid` directory!
        let att_rel = format!(".claude/projects/-workspace/{orig_sid}/tool-results/r1.txt");
        let ack_att = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Attachment,
                &att_rel,
                1,
                0,
                b"sidecar-body",
                true,
            ))
            .expect("routed attachment");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(att_path),
            ..
        } = ack_att
        else {
            panic!("expected routed attachment ACK");
        };
        assert!(
            att_path.to_string_lossy().contains(&fork_sid),
            "sidecar MUST route into forked session dir `{fork_sid}`, got {}",
            att_path.display()
        );
    }

    #[test]
    fn p1_26_grok_conflict_fork_preserves_updates_jsonl_and_rewrites_summary_id() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));

        let orig_sid = "grok-sess-100";
        let existing_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        fs::create_dir_all(&existing_dir).unwrap();
        fs::write(existing_dir.join("updates.jsonl"), "{\"host\":true}\n").unwrap();

        let adapter = crate::agent_adapter::GrokAdapter;
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let rel_updates = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");
        let rel_summary = format!(".grok/sessions/{guest_group}/{orig_sid}/summary.json");
        let ack_u = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &rel_updates,
                1,
                0,
                b"{\"type\":\"message\",\"text\":\"hello\"}\n",
                true,
            ))
            .expect("grok conflict fork");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork_updates_path),
            ..
        } = ack_u
        else {
            panic!("expected grok fork ACK: {ack_u:?}");
        };
        assert_eq!(
            fork_updates_path.file_name().and_then(|n| n.to_str()),
            Some("updates.jsonl"),
            "grok fork MUST preserve canonical updates.jsonl filename"
        );
        let fork_dir = fork_updates_path.parent().unwrap();
        let fork_sid = fork_dir.file_name().and_then(|n| n.to_str()).unwrap();
        assert_ne!(fork_sid, orig_sid);

        let ack_s = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &rel_summary,
                1,
                0,
                format!("{{\"id\":\"{orig_sid}\",\"cwd\":\"/workspace\"}}").as_bytes(),
                true,
            ))
            .expect("grok summary in forked dir");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork_summary_path),
            ..
        } = ack_s
        else {
            panic!("expected grok summary ACK");
        };
        assert_eq!(fork_summary_path, fork_dir.join("summary.json"));
        let summary_val: Value =
            serde_json::from_str(&fs::read_to_string(&fork_summary_path).unwrap()).unwrap();
        assert_eq!(summary_val["id"].as_str(), Some(fork_sid));
    }

    #[test]
    fn p1_27_grok_prompt_history_is_ignored_without_error_or_host_write() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));

        let adapter = crate::agent_adapter::GrokAdapter;
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let rel = format!(".grok/sessions/{guest_group}/prompt_history.jsonl");
        let outcome = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                0,
                b"{\"prompt\":\"ls\"}\n",
                true,
            ))
            .expect("prompt_history.jsonl must be ignored cleanly");
        assert!(matches!(
            outcome,
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: None,
                ..
            }
        ));
        assert!(proj.committed_host_paths().is_empty());
    }

    #[test]
    fn p1_28_explicit_resume_missing_transcript_sets_priority_resume_error() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        let adapter = crate::agent_adapter::ClaudeAdapter;
        let proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: Some("missing-session-id-999"),
            skip_project_in: true,
        });
        let err = proj
            .priority_resume_error()
            .expect("missing explicit --resume target must populate priority_resume_error");
        assert!(
            err.contains("missing-session-id-999"),
            "error should mention missing session id: {err}"
        );
    }

    #[test]
    fn p2_27_claude_session_owner_only_chunk_does_not_create_empty_host_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        let adapter = crate::agent_adapter::ClaudeAdapter;
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state_dir,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: adapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let sid = "22222222-3333-4444-5555-666666666666";
        let rel = format!(".claude/projects/-workspace/{sid}.jsonl");
        let owner_only = b"{\"type\":\"session-owner\",\"owner\":\"guest\"}\n";
        let ack1 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                0,
                owner_only,
                true,
            ))
            .expect("session-owner-only chunk");
        assert!(matches!(
            ack1,
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: None,
                ..
            }
        ));
        let host_bucket = project_dir_key(&ws_canon);
        let expected_host_file = home
            .join(".claude/projects")
            .join(host_bucket)
            .join(format!("{sid}.jsonl"));
        assert!(
            !expected_host_file.exists(),
            "session-owner-only chunk MUST NOT leave a 0-byte file on host"
        );

        // Once substantive content arrives, host file is created cleanly.
        let turn1 = format!(
            "{{\"type\":\"user\",\"sessionId\":\"{sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"user\",\"content\":\"real\"}}}}\n"
        );
        let ack2 = proj
            .apply_chunk(&make_chunk(
                "claude",
                SyncArtifactKind::Transcript,
                &rel,
                1,
                owner_only.len() as u64,
                turn1.as_bytes(),
                true,
            ))
            .expect("substantive chunk after session-owner");
        assert!(matches!(
            ack2,
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: Some(_),
                ..
            }
        ));
        assert!(expected_host_file.is_file());
        assert!(
            fs::read_to_string(&expected_host_file)
                .unwrap()
                .contains("\"real\"")
        );
    }

    #[test]
    fn p1_32_resolve_native_provider_home_honors_env_precedence() {
        let base = PathBuf::from("/fake/home");
        // CLAUDE_HOME wins over CLAUDE_CONFIG_DIR.
        let p1 = resolve_native_provider_home_with_env("claude", &base, |k| match k {
            "CLAUDE_HOME" => Some("/custom/claude-home".into()),
            "CLAUDE_CONFIG_DIR" => Some("/custom/claude-cfg".into()),
            _ => None,
        });
        assert_eq!(p1, PathBuf::from("/custom/claude-home"));

        // CLAUDE_CONFIG_DIR wins when CLAUDE_HOME is absent/blank.
        let p2 = resolve_native_provider_home_with_env("claude", &base, |k| match k {
            "CLAUDE_HOME" => Some("   ".into()),
            "CLAUDE_CONFIG_DIR" => Some("/custom/claude-cfg".into()),
            _ => None,
        });
        assert_eq!(p2, PathBuf::from("/custom/claude-cfg"));

        // CODEX_HOME and GROK_HOME honored cleanly.
        let p3 = resolve_native_provider_home_with_env("codex", &base, |k| {
            (k == "CODEX_HOME").then(|| "/custom/codex".into())
        });
        assert_eq!(p3, PathBuf::from("/custom/codex"));

        let p4 = resolve_native_provider_home_with_env("grok", &base, |k| {
            (k == "GROK_HOME").then(|| "/custom/grok".into())
        });
        assert_eq!(p4, PathBuf::from("/custom/grok"));

        // Default fallbacks when env unset.
        assert_eq!(
            resolve_native_provider_home_with_env("claude", &base, |_| None),
            base.join(".claude")
        );
    }

    #[test]
    fn r4_p1_01_grok_pending_create_reserves_session_fork_for_interleaved_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let orig_sid = "11111111-1111-4111-8111-111111111111";

        // Pre-populate an unrelated existing host Grok session under `orig_sid`.
        let host_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        fs::create_dir_all(&host_dir).unwrap();
        fs::write(
            host_dir.join("summary.json"),
            br#"{"session_id":"11111111-1111-4111-8111-111111111111","title":"host-orig"}"#,
        )
        .unwrap();
        fs::write(
            host_dir.join("chat_history.jsonl"),
            b"{\"role\":\"user\",\"content\":\"host-chat\"}\n",
        )
        .unwrap();

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let chat_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/chat_history.jsonl");
        let upd_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");
        let chat_line = b"{\"role\":\"user\",\"content\":\"guest chat\"}\n";
        let upd_bytes = b"{\"type\":\"user_message\",\"content\":\"guest upd\"}\n";

        // 1. Fail parent-dir sync on first Grok artifact (`chat_history.jsonl`) fork dir.
        crate::cage_fs::inject_next_dir_sync_failure_under_prefix(
            &home.join(".grok/sessions").join(&host_group),
        );
        let err1 = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel,
                1,
                0,
                chat_line,
                true,
            ))
            .expect_err("injected parent-dir sync failure must fail closed");
        assert!(err1.to_string().contains("injected"));

        // 2. Before retrying `chat_history.jsonl`, guestd commits sibling `updates.jsonl`!
        let ack_upd = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel,
                2,
                0,
                upd_bytes,
                true,
            ))
            .expect("interleaved sibling updates.jsonl must succeed in reserved fork");
        let upd_path = match ack_upd {
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: Some(p),
                ..
            } => p,
            other => panic!("expected durable ack, got {other:?}"),
        };

        // 3. Retry `chat_history.jsonl` — MUST land in the EXACT SAME fork directory!
        let ack_chat = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel,
                1,
                0,
                chat_line,
                true,
            ))
            .expect("retried chat_history.jsonl must resume cleanly");
        let chat_path = match ack_chat {
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: Some(p),
                ..
            } => p,
            other => panic!("expected durable ack, got {other:?}"),
        };

        assert_eq!(
            chat_path.parent(),
            upd_path.parent(),
            "interleaved Grok siblings MUST resolve to ONE single fork directory"
        );
        assert_ne!(chat_path.parent().unwrap(), host_dir.as_path());
        assert_eq!(
            proj.active_committed_session_ids().len(),
            1,
            "active committed SIDs MUST contain exactly one fork SID"
        );
        assert!(
            fs::read_to_string(host_dir.join("summary.json"))
                .unwrap()
                .contains("host-orig")
        );
    }

    #[test]
    fn r4_p1_02_grok_sibling_collision_migrates_verified_updates_transcript() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let sid = "22222222-2222-4222-8222-222222222222";

        let host_dir = home.join(".grok/sessions").join(&host_group).join(sid);
        fs::create_dir_all(&host_dir).unwrap();
        let upd_init = b"{\"type\":\"user_message\",\"content\":\"turn1\"}\n";
        fs::write(host_dir.join("updates.jsonl"), upd_init).unwrap();

        // Seed `updates.jsonl` ONLY (no `chat_history.jsonl` yet).
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });
        assert!(proj.priority_resume_error().is_none());

        // Native host process externally creates a conflicting `chat_history.jsonl`.
        fs::write(
            host_dir.join("chat_history.jsonl"),
            b"{\"role\":\"user\",\"content\":\"native-conflict\"}\n",
        )
        .unwrap();

        // Guest commits its first `chat_history.jsonl` -> collides on already-owned session!
        let chat_rel = format!(".grok/sessions/{guest_group}/{sid}/chat_history.jsonl");
        let guest_chat = b"{\"role\":\"user\",\"content\":\"guest-chat\"}\n";
        let ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel,
                1,
                0,
                guest_chat,
                true,
            ))
            .expect("sibling collision fork must succeed");
        let fork_chat = match ack {
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: Some(p),
                ..
            } => p,
            other => panic!("expected durable ack, got {other:?}"),
        };
        let fork_dir = fork_chat.parent().unwrap();
        assert_ne!(fork_dir, host_dir.as_path());
        assert_eq!(
            fs::read(fork_dir.join("updates.jsonl")).unwrap(),
            upd_init,
            "fork MUST contain the complete verified updates.jsonl transcript"
        );
        assert_eq!(
            fs::read(fork_dir.join("chat_history.jsonl")).unwrap(),
            guest_chat
        );
        assert!(
            fs::read_to_string(host_dir.join("chat_history.jsonl"))
                .unwrap()
                .contains("native-conflict"),
            "original native chat_history.jsonl must remain untouched"
        );
    }

    #[test]
    fn r4_p1_03_claude_sidecar_migration_retry_replaces_stale_copy_and_uses_verified_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = crate::providers::claude_code::project_dir_key(&ws_canon);
        let orig_sid = "33333333-3333-4333-8333-333333333333";
        let fork_sid = "44444444-4444-4444-8444-444444444444";

        let anchor = home.join(".claude/projects");
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        // Commit sidecar A (subagent jsonl) and sidecar B (attachment) on `orig_sid`.
        let sub_rel = format!(".claude/projects/-workspace/{orig_sid}/subagents/agent-1.jsonl");
        let sub_line1 = format!(
            "{{\"type\":\"user\",\"sessionId\":\"{orig_sid}\",\"content\":\"sub-initial\"}}\n"
        );
        proj.apply_chunk(&make_chunk(
            "claude",
            SyncArtifactKind::Transcript,
            &sub_rel,
            1,
            0,
            sub_line1.as_bytes(),
            true,
        ))
        .unwrap();

        let att_rel = format!(".claude/projects/-workspace/{orig_sid}/tool-results/call_1.txt");
        let att_initial = b"attachment-initial";
        proj.apply_chunk(&make_chunk(
            "claude",
            SyncArtifactKind::Attachment,
            &att_rel,
            2,
            0,
            att_initial,
            true,
        ))
        .unwrap();

        // Simulate a partial migration where THIS projection copied `subagents/agent-1.jsonl`
        // AND wrote `tool-results/call_1.txt` (`att_initial`) into `fork_sid`, then
        // failed on `tool-results` parent-dir sync!
        let fork_att = anchor
            .join(&slug)
            .join(fork_sid)
            .join("tool-results/call_1.txt");
        let fork_att_dir = anchor.join(&slug).join(fork_sid).join("tool-results");
        crate::cage_fs::inject_next_dir_sync_failure_under_prefix(&fork_att_dir);
        let first_err = proj
            .migrate_tracked_claude_sidecars_to_fork(orig_sid, orig_sid, fork_sid, &anchor, &slug)
            .unwrap_err();
        assert!(
            first_err.to_string().contains("sync") || first_err.to_string().contains("copy"),
            "first partial migration should fail on injected tool-results dir sync: {first_err}"
        );
        assert_eq!(fs::read(&fork_att).unwrap(), att_initial);

        // Guest updates attachment A on `orig_sid` before retry, AND an external
        // native writer appends an unrelated line to `agent-1.jsonl`.
        let att_updated = b"attachment-updated";
        proj.apply_chunk(&make_chunk(
            "claude",
            SyncArtifactKind::Attachment,
            &att_rel,
            3,
            0,
            att_updated,
            true,
        ))
        .unwrap();
        let orig_sub = anchor
            .join(&slug)
            .join(orig_sid)
            .join("subagents/agent-1.jsonl");
        let mut mutated_sub = fs::read(&orig_sub).unwrap();
        mutated_sub
            .extend_from_slice(b"{\"type\":\"user\",\"content\":\"external-native-append\"}\n");
        fs::write(&orig_sub, &mutated_sub).unwrap();

        // R9 P1-04: Before retry, verify an independent destination-side native
        // edit in a separate fork target is NEVER overwritten!
        let native_fork_sid = "55555555-5555-4555-8555-555555555555";
        let native_fork_att = anchor
            .join(&slug)
            .join(native_fork_sid)
            .join("tool-results/call_1.txt");
        fs::create_dir_all(native_fork_att.parent().unwrap()).unwrap();
        let native_dst_bytes = b"independent-native-destination-edit";
        fs::write(&native_fork_att, native_dst_bytes).unwrap();
        let native_conflict = proj
            .migrate_tracked_claude_sidecars_to_fork(
                orig_sid,
                orig_sid,
                native_fork_sid,
                &anchor,
                &slug,
            )
            .expect_err("must refuse overwriting independently modified destination sidecar");
        assert!(
            native_conflict.to_string().contains("independently"),
            "unexpected native conflict error: {native_conflict}"
        );
        assert_eq!(
            fs::read(&native_fork_att).unwrap(),
            native_dst_bytes,
            "independently modified destination sidecar MUST remain untouched"
        );

        // Now retry against `fork_sid` (whose stale copy WAS written by THIS
        // projection): MUST replace stale `call_1.txt` with `att_updated` AND
        // reconstruct `agent-1.jsonl` from its verified prefix!
        proj.migrate_tracked_claude_sidecars_to_fork(orig_sid, orig_sid, fork_sid, &anchor, &slug)
            .expect("retry migration must succeed for projection-owned stale copy");

        assert_eq!(
            fs::read(&fork_att).unwrap(),
            att_updated,
            "stale projection-owned fork copy MUST be replaced with fresh updated attachment bytes"
        );
        let fork_sub = anchor
            .join(&slug)
            .join(fork_sid)
            .join("subagents/agent-1.jsonl");
        let fork_sub_text = fs::read_to_string(&fork_sub).unwrap();
        assert!(fork_sub_text.contains(fork_sid));
        assert!(
            !fork_sub_text.contains("external-native-append"),
            "subagent migration MUST use verified prefix, never copying external native appends"
        );
        let tracked_att = proj.artifacts.get(&att_rel).unwrap();
        assert_eq!(tracked_att.host_path, fork_att);
        assert_eq!(tracked_att.host_committed, att_updated.len() as u64);
    }

    #[test]
    fn r4_p1_04_grok_metadata_external_edit_forks_preserving_native_summary() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let sid = "55555555-5555-4555-8555-555555555555";

        let host_dir = home.join(".grok/sessions").join(&host_group).join(sid);
        fs::create_dir_all(&host_dir).unwrap();
        let orig_summary = format!("{{\"session_id\":\"{sid}\",\"title\":\"initial\"}}");
        let orig_updates = b"{\"type\":\"user_message\",\"content\":\"hello\"}\n";
        fs::write(host_dir.join("summary.json"), orig_summary.as_bytes()).unwrap();
        fs::write(host_dir.join("updates.jsonl"), orig_updates).unwrap();

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });

        // Native Grok edits `summary.json` externally after projection!
        let native_edited =
            format!("{{\"session_id\":\"{sid}\",\"title\":\"native-edited-title\"}}");
        fs::write(host_dir.join("summary.json"), native_edited.as_bytes()).unwrap();

        // Guest delivers an updated `summary.json` snapshot -> MUST NOT overwrite native edit!
        let sum_rel = format!(".grok/sessions/{guest_group}/{sid}/summary.json");
        let guest_summary = format!("{{\"session_id\":\"{sid}\",\"title\":\"guest-updated\"}}");
        let ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                guest_summary.as_bytes(),
                true,
            ))
            .expect("metadata conflict fork must succeed");
        let fork_sum = match ack {
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: Some(p),
                ..
            } => p,
            other => panic!("expected durable ack, got {other:?}"),
        };
        assert_ne!(fork_sum.parent().unwrap(), host_dir.as_path());
        assert_eq!(
            fs::read_to_string(host_dir.join("summary.json")).unwrap(),
            native_edited,
            "externally edited native summary.json MUST remain 100% intact"
        );
        assert!(
            fs::read_to_string(&fork_sum)
                .unwrap()
                .contains("guest-updated")
        );
        assert_eq!(
            fs::read(fork_sum.parent().unwrap().join("updates.jsonl")).unwrap(),
            orig_updates,
            "coherent metadata conflict fork MUST preserve updates.jsonl"
        );
    }

    #[test]
    fn r5_p1_01_grok_retry_refreshes_intervening_acknowledged_updates_into_fork() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));

        let sid2 = "a2222222-2222-4222-8222-222222222222";
        let host_dir2 = home.join(".grok/sessions").join(&host_group).join(sid2);
        fs::create_dir_all(&host_dir2).unwrap();
        let upd_turn1 = b"{\"type\":\"user_message\",\"content\":\"turn1\"}\n";
        let guest_chat = b"{\"role\":\"user\",\"content\":\"guest-chat\"}\n";
        fs::write(host_dir2.join("updates.jsonl"), upd_turn1).unwrap();
        let mut proj2 = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid2),
            skip_project_in: false,
        });
        let chat_rel2 = format!(".grok/sessions/{guest_group}/{sid2}/chat_history.jsonl");
        let upd_rel2 = format!(".grok/sessions/{guest_group}/{sid2}/updates.jsonl");
        let fork_sid2 = "a3333333-3333-4333-8333-333333333333";
        let fork_rel_dirs2 = vec![host_group.clone(), fork_sid2.to_string()];
        let fork_dir2 = home
            .join(".grok/sessions")
            .join(&host_group)
            .join(fork_sid2);
        fs::create_dir_all(&fork_dir2).unwrap();
        // Exact state after `prepare_grok_fork_dir` copied turn1 `updates.jsonl`
        // and `chat_history.jsonl` failed on parent-directory fsync:
        fs::write(fork_dir2.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(fork_dir2.join("chat_history.jsonl"), guest_chat).unwrap();
        proj2.pending_grok_fork_map.insert(
            sid2.to_string(),
            (fork_rel_dirs2.clone(), fork_sid2.to_string()),
        );
        let retry_key = make_create_retry_key(1, 0, guest_chat);
        proj2.pending_create_sync.insert(
            chat_rel2.clone(),
            PendingCreateSync {
                rel_dirs: fork_rel_dirs2,
                filename: "chat_history.jsonl".to_string(),
                host_path: fork_dir2.join("chat_history.jsonl"),
                committed_bytes: guest_chat.to_vec(),
                committed_sha256: sha256_bytes_hex(guest_chat),
                retry_key,
                forked_sid: Some(fork_sid2.to_string()),
                migrated_grok_companions: vec![("updates.jsonl".to_string(), upd_turn1.to_vec())],
            },
        );

        // Intervening acknowledged turn2 commits to tracked `updates.jsonl` at original path!
        let upd_turn2 = b"{\"type\":\"assistant_message\",\"content\":\"turn2-acknowledged\"}\n";
        let ack_u2 = proj2
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel2,
                1,
                upd_turn1.len() as u64,
                upd_turn2,
                true,
            ))
            .expect("intervening updates.jsonl append must commit");
        assert!(matches!(
            ack_u2,
            ProjectionApplyOutcome::Ack { durable: true, .. }
        ));

        // Now guest retries `chat_history.jsonl` -> MUST refresh `updates.jsonl` in fork dir
        // so turn2 is preserved AND never lost!
        let ack_chat2 = proj2
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel2,
                1,
                0,
                guest_chat,
                true,
            ))
            .expect("retried chat_history.jsonl must succeed");
        assert!(matches!(
            ack_chat2,
            ProjectionApplyOutcome::Ack {
                durable: true,
                host_path: Some(_),
                ..
            }
        ));
        let fork_updates = fs::read_to_string(fork_dir2.join("updates.jsonl")).unwrap();
        assert!(
            fork_updates.contains("turn1") && fork_updates.contains("turn2-acknowledged"),
            "retried Grok fork MUST refresh tracked updates.jsonl to include intervening acknowledged turn2; got: {fork_updates}"
        );
        let tracked_u = proj2.artifacts.get(&upd_rel2).unwrap();
        assert_eq!(tracked_u.host_path, fork_dir2.join("updates.jsonl"));
        assert_eq!(
            tracked_u.host_committed,
            (upd_turn1.len() + upd_turn2.len()) as u64
        );
    }

    #[test]
    fn r5_p1_02_untracked_grok_metadata_in_active_fork_preserves_native_summary() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let orig_sid = "b1111111-1111-4111-8111-111111111111";

        // Existing unrelated host dir triggers transcript collision fork.
        let orig_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        fs::create_dir_all(&orig_dir).unwrap();
        fs::write(orig_dir.join("updates.jsonl"), b"{\"host\":true}\n").unwrap();

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let upd_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");
        let upd_bytes = b"{\"type\":\"user_message\",\"content\":\"forked-turn\"}\n";
        let ack_u = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel,
                1,
                0,
                upd_bytes,
                true,
            ))
            .unwrap();
        let ProjectionApplyOutcome::Ack {
            host_path: Some(fork_upd_path),
            ..
        } = ack_u
        else {
            panic!("expected forked updates path");
        };
        let fork1_dir = fork_upd_path.parent().unwrap().to_path_buf();

        // Native process externally creates `summary.json` INSIDE the active fork dir
        // BEFORE the guest ever emits its first metadata snapshot!
        let native_summary = "{\"title\":\"native-created-in-fork1\"}";
        fs::write(fork1_dir.join("summary.json"), native_summary).unwrap();

        // Guest sends its first untracked `summary.json` -> MUST NOT overwrite native_summary!
        let sum_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/summary.json");
        let guest_summary = format!("{{\"id\":\"{orig_sid}\",\"title\":\"guest-summary\"}}");
        let ack_s = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                guest_summary.as_bytes(),
                true,
            ))
            .expect("untracked metadata collision inside active fork must fork safely");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork2_sum_path),
            ..
        } = ack_s
        else {
            panic!("expected durable metadata ack");
        };
        let fork2_dir = fork2_sum_path.parent().unwrap();
        assert_ne!(fork2_dir, fork1_dir.as_path());
        assert_eq!(
            fs::read_to_string(fork1_dir.join("summary.json")).unwrap(),
            native_summary,
            "native summary.json created in fork1 MUST remain completely intact"
        );
        assert_eq!(
            fs::read(fork2_dir.join("updates.jsonl")).unwrap(),
            upd_bytes,
            "fork2 MUST preserve tracked updates.jsonl coherently"
        );
    }

    #[test]
    fn r5_p1_03_oversized_sibling_prevents_ambiguous_prefix_resume_for_codex_and_grok() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        // 1. Codex: two same-workspace rollouts share prefix `deadbeef`, one oversized!
        let codex_dir = home.join(".codex/sessions/2026/12/30");
        fs::create_dir_all(&codex_dir).unwrap();
        let c_small_sid = "deadbeef-0000-4000-8000-000000000001";
        let c_big_sid = "deadbeef-0000-4000-8000-000000000002";
        let ws_json = serde_json::to_string(&ws_canon.to_string_lossy()).unwrap();
        fs::write(
            codex_dir.join(format!("rollout-2026-12-30T10-00-00-{c_small_sid}.jsonl")),
            format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{c_small_sid}\",\"cwd\":{ws_json}}}}}\n"),
        )
        .unwrap();
        let mut big_codex = format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{c_big_sid}\",\"cwd\":{ws_json}}}}}\n"
        )
        .into_bytes();
        let mut spec_codex = CodexAdapter.session_store();
        spec_codex.same_sid_max_bytes = 256;
        big_codex.extend_from_slice(&vec![b'x'; 512]);
        fs::write(
            codex_dir.join(format!("rollout-2026-12-30T10-01-00-{c_big_sid}.jsonl")),
            &big_codex,
        )
        .unwrap();

        let proj_codex = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "codex",
            store_spec: spec_codex,
            priority_resume_id: Some("deadbeef"),
            skip_project_in: false,
        });
        let cerr = proj_codex
            .priority_resume_error()
            .expect("ambiguous Codex prefix with oversized sibling MUST fail closed");
        assert!(
            cerr.contains("ambiguous"),
            "expected ambiguity error, got: {cerr}"
        );
        assert!(!proj_codex.resume_sid_remaps.contains_key("deadbeef"));

        // 2. Grok: two same-workspace sessions share prefix `cafebabe`, one oversized!
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let g_small = home
            .join(".grok/sessions")
            .join(&host_group)
            .join("cafebabe-1111");
        let g_big = home
            .join(".grok/sessions")
            .join(&host_group)
            .join("cafebabe-2222");
        fs::create_dir_all(&g_small).unwrap();
        fs::create_dir_all(&g_big).unwrap();
        fs::write(
            g_small.join("updates.jsonl"),
            b"{\"type\":\"user_message\"}\n",
        )
        .unwrap();
        fs::write(g_big.join("updates.jsonl"), vec![b'y'; 512]).unwrap();
        let mut spec_grok = GrokAdapter.session_store();
        spec_grok.same_sid_max_bytes = 256;

        let proj_grok = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: spec_grok,
            priority_resume_id: Some("cafebabe"),
            skip_project_in: false,
        });
        let gerr = proj_grok
            .priority_resume_error()
            .expect("ambiguous Grok prefix with oversized sibling MUST fail closed");
        assert!(
            gerr.contains("ambiguous"),
            "expected ambiguity error, got: {gerr}"
        );
        assert!(!proj_grok.resume_sid_remaps.contains_key("cafebabe"));
    }

    #[test]
    fn r6_p1_01_grok_metadata_promoting_pending_fork_refreshes_intervening_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let sid = "c1111111-1111-4111-8111-111111111111";

        let host_dir = home.join(".grok/sessions").join(&host_group).join(sid);
        fs::create_dir_all(&host_dir).unwrap();
        let upd_turn1 = b"{\"type\":\"user_message\",\"content\":\"turn1\"}\n";
        let guest_chat = b"{\"role\":\"user\",\"content\":\"guest-chat\"}\n";
        fs::write(host_dir.join("updates.jsonl"), upd_turn1).unwrap();

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });

        // Simulate `chat_history.jsonl` having prepared `fork1` with turn1 and failed dir-sync.
        let chat_rel = format!(".grok/sessions/{guest_group}/{sid}/chat_history.jsonl");
        let upd_rel = format!(".grok/sessions/{guest_group}/{sid}/updates.jsonl");
        let sum_rel = format!(".grok/sessions/{guest_group}/{sid}/summary.json");
        let fork_sid = "c2222222-2222-4222-8222-222222222222";
        let fork_rel_dirs = vec![host_group.clone(), fork_sid.to_string()];
        let fork_dir = home.join(".grok/sessions").join(&host_group).join(fork_sid);
        fs::create_dir_all(&fork_dir).unwrap();
        fs::write(fork_dir.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(fork_dir.join("chat_history.jsonl"), guest_chat).unwrap();
        proj.pending_grok_fork_map.insert(
            sid.to_string(),
            (fork_rel_dirs.clone(), fork_sid.to_string()),
        );
        proj.pending_create_sync.insert(
            chat_rel.clone(),
            PendingCreateSync {
                rel_dirs: fork_rel_dirs,
                filename: "chat_history.jsonl".to_string(),
                host_path: fork_dir.join("chat_history.jsonl"),
                committed_bytes: guest_chat.to_vec(),
                committed_sha256: sha256_bytes_hex(guest_chat),
                retry_key: make_create_retry_key(1, 0, guest_chat),
                forked_sid: Some(fork_sid.to_string()),
                migrated_grok_companions: vec![("updates.jsonl".to_string(), upd_turn1.to_vec())],
            },
        );

        // Intervening acknowledged turn2 commits on original `updates.jsonl`.
        let upd_turn2 = b"{\"type\":\"assistant_message\",\"content\":\"turn2-before-summary\"}\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            upd_turn1.len() as u64,
            upd_turn2,
            true,
        ))
        .unwrap();

        // `summary.json` arrives BEFORE `chat_history.jsonl` retry -> promotes fork AND
        // MUST refresh `updates.jsonl` so `turn2-before-summary` is NOT lost!
        let summary_bytes = format!("{{\"id\":\"{sid}\",\"title\":\"after-turn2\"}}");
        let ack_sum = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                summary_bytes.as_bytes(),
                true,
            ))
            .expect("summary promoting pending fork must succeed");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(sum_path),
            ..
        } = ack_sum
        else {
            panic!("expected durable summary ack");
        };
        let active_fork_dir = sum_path.parent().unwrap();
        let active_updates = fs::read_to_string(active_fork_dir.join("updates.jsonl")).unwrap();
        assert!(
            active_updates.contains("turn1") && active_updates.contains("turn2-before-summary"),
            "summary.json promoting pending fork MUST refresh intervening acknowledged turn2; got: {active_updates}"
        );
    }

    #[test]
    fn r6_p1_02_grok_retry_preserves_independent_native_edit_inside_pending_fork() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let sid = "d1111111-1111-4111-8111-111111111111";

        let host_dir = home.join(".grok/sessions").join(&host_group).join(sid);
        fs::create_dir_all(&host_dir).unwrap();
        let upd_turn1 = b"{\"type\":\"user_message\",\"content\":\"turn1\"}\n";
        let guest_chat = b"{\"role\":\"user\",\"content\":\"guest-chat\"}\n";
        fs::write(host_dir.join("updates.jsonl"), upd_turn1).unwrap();

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });

        let chat_rel = format!(".grok/sessions/{guest_group}/{sid}/chat_history.jsonl");
        let upd_rel = format!(".grok/sessions/{guest_group}/{sid}/updates.jsonl");
        let fork1_sid = "d2222222-2222-4222-8222-222222222222";
        let fork1_rel_dirs = vec![host_group.clone(), fork1_sid.to_string()];
        let fork1_dir = home
            .join(".grok/sessions")
            .join(&host_group)
            .join(fork1_sid);
        fs::create_dir_all(&fork1_dir).unwrap();
        fs::write(fork1_dir.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(fork1_dir.join("chat_history.jsonl"), guest_chat).unwrap();
        proj.pending_grok_fork_map.insert(
            sid.to_string(),
            (fork1_rel_dirs.clone(), fork1_sid.to_string()),
        );
        proj.pending_create_sync.insert(
            chat_rel.clone(),
            PendingCreateSync {
                rel_dirs: fork1_rel_dirs,
                filename: "chat_history.jsonl".to_string(),
                host_path: fork1_dir.join("chat_history.jsonl"),
                committed_bytes: guest_chat.to_vec(),
                committed_sha256: sha256_bytes_hex(guest_chat),
                retry_key: make_create_retry_key(1, 0, guest_chat),
                forked_sid: Some(fork1_sid.to_string()),
                migrated_grok_companions: vec![("updates.jsonl".to_string(), upd_turn1.to_vec())],
            },
        );

        // Native process appends an independent turn to `fork1/updates.jsonl` AND
        // guest appends `turn2` to `orig/updates.jsonl` before retry!
        let native_append =
            b"{\"type\":\"user_message\",\"content\":\"independent-native-edit\"}\n";
        let mut fork1_native = upd_turn1.to_vec();
        fork1_native.extend_from_slice(native_append);
        fs::write(fork1_dir.join("updates.jsonl"), &fork1_native).unwrap();

        let upd_turn2 = b"{\"type\":\"assistant_message\",\"content\":\"guest-turn2\"}\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            upd_turn1.len() as u64,
            upd_turn2,
            true,
        ))
        .unwrap();

        // Retry `chat_history.jsonl`: MUST NOT overwrite `fork1/updates.jsonl`!
        // Instead preserves `fork1` untouched and commits guest state to fresh `fork2`!
        let ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel,
                1,
                0,
                guest_chat,
                true,
            ))
            .expect("retry with native edit in pending fork must fork cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork2_chat),
            ..
        } = ack
        else {
            panic!("expected durable ack");
        };
        let fork2_dir = fork2_chat.parent().unwrap();
        assert_ne!(fork2_dir, fork1_dir.as_path());
        assert_eq!(
            fs::read(fork1_dir.join("updates.jsonl")).unwrap(),
            fork1_native,
            "independent native edit in fork1/updates.jsonl MUST remain 100% intact"
        );
        let fork2_updates = fs::read_to_string(fork2_dir.join("updates.jsonl")).unwrap();
        assert!(
            fork2_updates.contains("turn1")
                && fork2_updates.contains("guest-turn2")
                && !fork2_updates.contains("independent-native-edit"),
            "fork2 must carry complete guest updates without overwriting or contaminating fork1"
        );
    }

    #[test]
    fn r7_p1_01_tracked_grok_metadata_preserves_native_edit_in_pending_fork() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let sid = "e1111111-1111-4111-8111-111111111111";

        let host_dir = home.join(".grok/sessions").join(&host_group).join(sid);
        fs::create_dir_all(&host_dir).unwrap();
        let upd_turn1 = b"{\"type\":\"user_message\",\"content\":\"turn1\"}\n";
        let orig_summary = format!("{{\"id\":\"{sid}\",\"title\":\"initial\"}}");
        let guest_chat = b"{\"role\":\"user\",\"content\":\"guest-chat\"}\n";
        fs::write(host_dir.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(host_dir.join("summary.json"), orig_summary.as_bytes()).unwrap();

        // Both `updates.jsonl` AND `summary.json` are seeded & tracked on `orig_sid`!
        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });

        let chat_rel = format!(".grok/sessions/{guest_group}/{sid}/chat_history.jsonl");
        let upd_rel = format!(".grok/sessions/{guest_group}/{sid}/updates.jsonl");
        let sum_rel = format!(".grok/sessions/{guest_group}/{sid}/summary.json");
        let fork1_sid = "e2222222-2222-4222-8222-222222222222";
        let fork1_rel_dirs = vec![host_group.clone(), fork1_sid.to_string()];
        let fork1_dir = home
            .join(".grok/sessions")
            .join(&host_group)
            .join(fork1_sid);
        fs::create_dir_all(&fork1_dir).unwrap();
        let fork1_orig_summary =
            rewrite_grok_summary_session_id(orig_summary.as_bytes(), fork1_sid);
        fs::write(fork1_dir.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(fork1_dir.join("summary.json"), &fork1_orig_summary).unwrap();
        fs::write(fork1_dir.join("chat_history.jsonl"), guest_chat).unwrap();
        proj.pending_grok_fork_map.insert(
            sid.to_string(),
            (fork1_rel_dirs.clone(), fork1_sid.to_string()),
        );
        proj.pending_create_sync.insert(
            chat_rel,
            PendingCreateSync {
                rel_dirs: fork1_rel_dirs,
                filename: "chat_history.jsonl".to_string(),
                host_path: fork1_dir.join("chat_history.jsonl"),
                committed_bytes: guest_chat.to_vec(),
                committed_sha256: sha256_bytes_hex(guest_chat),
                retry_key: make_create_retry_key(1, 0, guest_chat),
                forked_sid: Some(fork1_sid.to_string()),
                migrated_grok_companions: vec![
                    ("updates.jsonl".to_string(), upd_turn1.to_vec()),
                    ("summary.json".to_string(), fork1_orig_summary),
                ],
            },
        );

        // Intervening acknowledged turn2 commits on `orig/updates.jsonl`, AND an
        // independent native process edits `fork1/summary.json`!
        let upd_turn2 = b"{\"type\":\"assistant_message\",\"content\":\"turn2\"}\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            upd_turn1.len() as u64,
            upd_turn2,
            true,
        ))
        .unwrap();
        let native_fork1_summary =
            format!("{{\"id\":\"{fork1_sid}\",\"title\":\"native-edit-in-fork1\"}}");
        fs::write(
            fork1_dir.join("summary.json"),
            native_fork1_summary.as_bytes(),
        )
        .unwrap();

        // Guest sends updated tracked `summary.json` -> MUST NOT overwrite `fork1/summary.json`
        // AND MUST NOT mutate `fork1/updates.jsonl`! Must create clean `fork2`!
        let guest_summary = format!("{{\"id\":\"{sid}\",\"title\":\"guest-updated\"}}");
        let ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                guest_summary.as_bytes(),
                true,
            ))
            .expect("tracked metadata promotion with native edit in fork1 must fork cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork2_sum),
            ..
        } = ack
        else {
            panic!("expected durable ack");
        };
        let fork2_dir = fork2_sum.parent().unwrap();
        assert_ne!(fork2_dir, fork1_dir.as_path());
        assert_eq!(
            fs::read_to_string(fork1_dir.join("summary.json")).unwrap(),
            native_fork1_summary,
            "independent native edit to fork1/summary.json MUST remain 100% intact"
        );
        assert_eq!(
            fs::read(fork1_dir.join("updates.jsonl")).unwrap(),
            upd_turn1,
            "fork1/updates.jsonl MUST NOT be mutated when native conflict triggers fork2 (R7 P2-02)"
        );
        assert!(
            fs::read_to_string(&fork2_sum)
                .unwrap()
                .contains("guest-updated")
        );
        let fork2_updates = fs::read_to_string(fork2_dir.join("updates.jsonl")).unwrap();
        assert!(fork2_updates.contains("turn1") && fork2_updates.contains("turn2"));
    }

    #[test]
    fn r8_p2_03_and_04_pending_primary_edit_blocks_metadata_and_new_transcript_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let sid = "f1111111-1111-4111-8111-111111111111";

        let host_dir = home.join(".grok/sessions").join(&host_group).join(sid);
        fs::create_dir_all(&host_dir).unwrap();
        let upd_turn1 = b"{\"type\":\"user_message\",\"content\":\"turn1\"}\n";
        let orig_summary = format!("{{\"id\":\"{sid}\",\"title\":\"initial\"}}");
        let guest_chat = b"{\"role\":\"user\",\"content\":\"guest-chat\"}\n";
        fs::write(host_dir.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(host_dir.join("summary.json"), orig_summary.as_bytes()).unwrap();

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid),
            skip_project_in: false,
        });

        let chat_rel = format!(".grok/sessions/{guest_group}/{sid}/chat_history.jsonl");
        let upd_rel = format!(".grok/sessions/{guest_group}/{sid}/updates.jsonl");
        let sum_rel = format!(".grok/sessions/{guest_group}/{sid}/summary.json");
        let fork1_sid = "f2222222-2222-4222-8222-222222222222";
        let fork1_rel_dirs = vec![host_group.clone(), fork1_sid.to_string()];
        let fork1_dir = home
            .join(".grok/sessions")
            .join(&host_group)
            .join(fork1_sid);
        fs::create_dir_all(&fork1_dir).unwrap();
        let fork1_orig_summary =
            rewrite_grok_summary_session_id(orig_summary.as_bytes(), fork1_sid);
        fs::write(fork1_dir.join("updates.jsonl"), upd_turn1).unwrap();
        fs::write(fork1_dir.join("summary.json"), &fork1_orig_summary).unwrap();
        fs::write(fork1_dir.join("chat_history.jsonl"), guest_chat).unwrap();
        proj.pending_grok_fork_map.insert(
            sid.to_string(),
            (fork1_rel_dirs.clone(), fork1_sid.to_string()),
        );
        proj.pending_create_sync.insert(
            chat_rel,
            PendingCreateSync {
                rel_dirs: fork1_rel_dirs,
                filename: "chat_history.jsonl".to_string(),
                host_path: fork1_dir.join("chat_history.jsonl"),
                committed_bytes: guest_chat.to_vec(),
                committed_sha256: sha256_bytes_hex(guest_chat),
                retry_key: make_create_retry_key(1, 0, guest_chat),
                forked_sid: Some(fork1_sid.to_string()),
                migrated_grok_companions: vec![
                    ("updates.jsonl".to_string(), upd_turn1.to_vec()),
                    ("summary.json".to_string(), fork1_orig_summary.clone()),
                ],
            },
        );

        // Intervening turn2 commits on `orig/updates.jsonl`, AND native edits
        // the pending primary `fork1/chat_history.jsonl`!
        let upd_turn2 = b"{\"type\":\"assistant_message\",\"content\":\"turn2\"}\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            upd_turn1.len() as u64,
            upd_turn2,
            true,
        ))
        .unwrap();
        let native_chat = b"{\"role\":\"user\",\"content\":\"native-edit-in-pending-chat\"}\n";
        fs::write(fork1_dir.join("chat_history.jsonl"), native_chat).unwrap();

        // Metadata promotion MUST detect the pending `chat_history.jsonl` edit,
        // leave ALL files in `fork1` 100% untouched, and fork cleanly to `fork2`!
        let guest_summary = format!("{{\"id\":\"{sid}\",\"title\":\"guest-updated\"}}");
        let ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                guest_summary.as_bytes(),
                true,
            ))
            .expect("metadata promotion with edited pending chat_history must fork cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork2_sum),
            ..
        } = ack
        else {
            panic!("expected durable ack");
        };
        assert_ne!(fork2_sum.parent().unwrap(), fork1_dir.as_path());
        assert_eq!(
            fs::read(fork1_dir.join("chat_history.jsonl")).unwrap(),
            native_chat
        );
        assert_eq!(
            fs::read(fork1_dir.join("updates.jsonl")).unwrap(),
            upd_turn1,
            "fork1/updates.jsonl MUST remain untouched when pending chat_history diverged"
        );
        assert_eq!(
            fs::read(fork1_dir.join("summary.json")).unwrap(),
            fork1_orig_summary,
            "fork1/summary.json MUST remain untouched when pending chat_history diverged"
        );

        // R8 P2-04: New sibling `chat_history.jsonl` arriving into a pending fork
        // whose `updates.jsonl` was edited natively MUST NOT create `chat_history.jsonl`
        // inside `fork1` before creating `fork2`!
        let sid_b = "f3333333-3333-4333-8333-333333333333";
        let host_dir_b = home.join(".grok/sessions").join(&host_group).join(sid_b);
        fs::create_dir_all(&host_dir_b).unwrap();
        fs::write(host_dir_b.join("updates.jsonl"), upd_turn1).unwrap();
        let mut proj_b = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(sid_b),
            skip_project_in: false,
        });
        let fork1_b_sid = "f4444444-4444-4444-8444-444444444444";
        let fork1_b_rel = vec![host_group.clone(), fork1_b_sid.to_string()];
        let fork1_b_dir = home
            .join(".grok/sessions")
            .join(&host_group)
            .join(fork1_b_sid);
        fs::create_dir_all(&fork1_b_dir).unwrap();
        let native_upd = b"{\"type\":\"user_message\",\"content\":\"native-fork1-b\"}\n";
        fs::write(fork1_b_dir.join("updates.jsonl"), native_upd).unwrap();
        proj_b
            .pending_grok_fork_map
            .insert(sid_b.to_string(), (fork1_b_rel, fork1_b_sid.to_string()));
        let chat_rel_b = format!(".grok/sessions/{guest_group}/{sid_b}/chat_history.jsonl");
        let ack_b = proj_b
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel_b,
                1,
                0,
                guest_chat,
                true,
            ))
            .expect("brand-new chat_history with native fork1 conflict must fork cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork2_b_chat),
            ..
        } = ack_b
        else {
            panic!("expected durable ack");
        };
        assert_ne!(fork2_b_chat.parent().unwrap(), fork1_b_dir.as_path());
        assert!(
            !fork1_b_dir.join("chat_history.jsonl").exists(),
            "fork1_b MUST NOT be mutated with a stray chat_history.jsonl when native conflict exists"
        );
        assert_eq!(
            fs::read(fork1_b_dir.join("updates.jsonl")).unwrap(),
            native_upd
        );
    }

    #[test]
    fn r8_p2_05_whitespace_exact_claude_prefix_file_does_not_suppress_full_id_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = crate::providers::claude_code::project_dir_key(&ws_canon);
        let pdir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&pdir).unwrap();

        let prefix = "abcdef12";
        let full_sid = "abcdef12-3456-4789-8abc-def012345678";
        // Nonempty whitespace-only file matching the exact prefix string!
        fs::write(pdir.join(format!("{prefix}.jsonl")), "   \n\t\n").unwrap();
        // Real matching full-ID transcript!
        fs::write(
            pdir.join(format!("{full_sid}.jsonl")),
            format!(
                "{{\"type\":\"user\",\"sessionId\":\"{full_sid}\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"real\"}}}}\n",
                ws_canon.display()
            ),
        )
        .unwrap();

        let proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: Some(prefix),
            skip_project_in: false,
        });
        assert!(
            proj.priority_resume_error().is_none(),
            "whitespace-only exact prefix file must not fail resume: {:?}",
            proj.priority_resume_error()
        );
        assert!(
            proj.seed_items()
                .iter()
                .any(|s| s.guest_session_id == full_sid && s.is_priority),
            "full-ID Claude transcript must be resolved and seeded"
        );
    }

    #[test]
    fn r9_p1_01_fresh_grok_fork_holds_destination_lock_through_publication() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let orig_sid = "11111111-1111-4111-8111-111111111111";

        // Seed an existing Grok session with updates.jsonl + summary.json.
        let orig_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        fs::create_dir_all(&orig_dir).unwrap();
        let upd_line = b"{\"type\":\"turn\",\"text\":\"seed\"}\n";
        fs::write(orig_dir.join("updates.jsonl"), upd_line).unwrap();
        let summary_bytes = format!(
            "{{\"session_id\":\"{orig_sid}\",\"working_dir\":\"{}\",\"title\":\"seed\"}}",
            ws_canon.display()
        );
        fs::write(orig_dir.join("summary.json"), &summary_bytes).unwrap();

        let proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: Some(orig_sid),
            skip_project_in: false,
        });

        // External edit to `orig_dir/updates.jsonl` triggers a fresh conflict fork
        // when `proj` appends turn 2. Verify `prepare_grok_fork_dir` locks the
        // fresh fork directory BEFORE writing companions!
        fs::write(
            orig_dir.join("updates.jsonl"),
            b"{\"type\":\"turn\",\"text\":\"seed\"}\n{\"type\":\"turn\",\"text\":\"native\"}\n",
        )
        .unwrap();
        let mut held_locks = Vec::new();
        let (fork_rel, fork_sid, _migrated) = proj
            .prepare_grok_fork_dir(
                &home.join(".grok/sessions"),
                &[host_group.clone(), orig_sid.to_string()],
                orig_sid,
                "updates.jsonl",
                true,
                &mut held_locks,
            )
            .expect("fresh fork preparation must succeed");
        assert_eq!(
            held_locks.len(),
            1,
            "fresh Grok fork MUST hold its own destination lock guard"
        );
        let fork_dir = home
            .join(".grok/sessions")
            .join(&fork_rel[0])
            .join(&fork_sid);
        // A concurrent launcher attempting a nonblocking try_lock on `fork_dir`'s
        // session lock MUST observe the lock as actively held!
        let lock_hash = sha256_bytes_hex(format!("grok:{}", fork_dir.to_string_lossy()).as_bytes());
        let lock_path = state
            .join("session-locks")
            .join(format!("{}.lock", &lock_hash[..24]));
        let probe_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("fresh fork lock file must exist");
        assert!(
            probe_file.try_lock().is_err(),
            "concurrent projection MUST be blocked by fresh fork's destination lock until publication completes"
        );
        drop(held_locks);
        probe_file
            .try_lock()
            .expect("lock must be released once publication guard drops");
    }

    #[test]
    fn r9_p1_02_deferred_grok_transcript_creation_refreshes_pending_fork_companions() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let orig_sid = "22222222-2222-4222-8222-222222222222";

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        // 1. Commit `updates.jsonl` turn A in `orig_dir`.
        let upd_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");
        let turn_a = b"{\"type\":\"turn\",\"text\":\"turn-A\"}\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            0,
            turn_a,
            true,
        ))
        .unwrap();

        // 2. Establish a `PendingHostCreate` artifact for `chat_history.jsonl` via
        //    an initially blank newline chunk.
        let chat_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/chat_history.jsonl");
        let blank = b"\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &chat_rel,
            1,
            0,
            blank,
            true,
        ))
        .unwrap();

        // 3. Establish the exact pending fork (`fork1`) state after `prepare_grok_fork_dir`
        //    migrated turn A into `fork1/updates.jsonl` and a sibling's primary write
        //    failed on parent-dir sync before fork routing committed.
        let fork1_sid = "22222222-fork-4222-8222-222222222222".to_string();
        let fork1_rel_dirs = vec![host_group.clone(), fork1_sid.clone()];
        let fork1_dir = home
            .join(".grok/sessions")
            .join(&fork1_rel_dirs[0])
            .join(&fork1_sid);
        fs::create_dir_all(&fork1_dir).unwrap();
        fs::write(fork1_dir.join("updates.jsonl"), turn_a).unwrap();
        let sum_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/summary.json");
        let pending_sum = format!("{{\"session_id\":\"{fork1_sid}\",\"title\":\"guest\"}}");
        fs::write(fork1_dir.join("summary.json"), pending_sum.as_bytes()).unwrap();
        proj.pending_grok_fork_map.insert(
            orig_sid.to_string(),
            (fork1_rel_dirs.clone(), fork1_sid.clone()),
        );
        proj.pending_create_sync.insert(
            sum_rel,
            PendingCreateSync {
                rel_dirs: fork1_rel_dirs,
                filename: "summary.json".to_string(),
                host_path: fork1_dir.join("summary.json"),
                committed_bytes: pending_sum.as_bytes().to_vec(),
                committed_sha256: sha256_bytes_hex(pending_sum.as_bytes()),
                retry_key: make_create_retry_key(1, 0, pending_sum.as_bytes()),
                forked_sid: Some(fork1_sid.clone()),
                migrated_grok_companions: vec![("updates.jsonl".to_string(), turn_a.to_vec())],
            },
        );

        // 4. Before `chat_history.jsonl` materializes, append acknowledged turn B
        //    to `updates.jsonl` in `orig_dir`!
        let turn_b = b"{\"type\":\"turn\",\"text\":\"turn-B\"}\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            turn_a.len() as u64,
            turn_b,
            true,
        ))
        .unwrap();

        // 5. Now `chat_history.jsonl` receives its first substantive batch via
        //    Case 0 (`PendingHostCreate`)! It MUST refresh `fork1/updates.jsonl`
        //    so turn B is present in the promoted active fork!
        let chat_turn = b"{\"role\":\"user\",\"content\":\"hello-deferred\"}\n";
        let ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &chat_rel,
                1,
                blank.len() as u64,
                chat_turn,
                true,
            ))
            .expect("deferred chat_history creation promoting pending fork must succeed");
        assert!(matches!(
            ack,
            ProjectionApplyOutcome::Ack { durable: true, .. }
        ));
        let fork1_updates = fs::read_to_string(fork1_dir.join("updates.jsonl")).unwrap();
        assert!(
            fork1_updates.contains("turn-A") && fork1_updates.contains("turn-B"),
            "deferred PendingHostCreate promotion MUST refresh companions with turn-B: {fork1_updates}"
        );
        assert_eq!(
            proj.session_fork_map.get(orig_sid).map(String::as_str),
            Some(fork1_sid.as_str())
        );
    }

    #[test]
    fn r9_p1_03_failed_first_grok_dir_sync_with_intervening_summary_does_not_split_session() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let orig_sid = "33333333-3333-4333-8333-333333333333";

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let orig_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        let upd_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");
        let sum_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/summary.json");
        let upd_bytes = b"{\"type\":\"turn\",\"text\":\"first\"}\n";
        let sum_bytes = format!("{{\"session_id\":\"{orig_sid}\",\"title\":\"new\"}}");

        // 1 & 2. Create `updates.jsonl` in initially empty `orig_dir`, failing parent dir sync.
        crate::cage_fs::inject_next_dir_sync_failure_under_prefix(&orig_dir);
        let err = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel,
                1,
                0,
                upd_bytes,
                true,
            ))
            .unwrap_err();
        assert!(err.to_string().contains("sync") || err.to_string().contains("create"));
        assert!(orig_dir.join("updates.jsonl").is_file());

        // 3. Deliver `summary.json` BEFORE retrying `updates.jsonl`.
        let sum_ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                sum_bytes.as_bytes(),
                true,
            ))
            .expect("summary.json must share our owned orig_dir instead of forking");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(sum_path),
            ..
        } = sum_ack
        else {
            panic!("expected durable summary ack");
        };
        assert_eq!(
            sum_path,
            orig_dir.join("summary.json"),
            "summary.json MUST land in orig_dir without falsely splitting into a fork"
        );

        // 4. Retry the original `updates.jsonl` batch.
        let upd_ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel,
                1,
                0,
                upd_bytes,
                true,
            ))
            .expect("retry of updates.jsonl must succeed cleanly in orig_dir");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(upd_path),
            ..
        } = upd_ack
        else {
            panic!("expected durable updates ack");
        };
        assert_eq!(upd_path, orig_dir.join("updates.jsonl"));
        assert!(
            proj.session_fork_map.is_empty(),
            "session must remain unified in orig_dir with zero spurious forks"
        );
        assert_eq!(
            proj.artifacts.get(&upd_rel).unwrap().host_session_id,
            orig_sid
        );
        assert_eq!(
            proj.artifacts.get(&sum_rel).unwrap().host_session_id,
            orig_sid
        );
    }

    #[test]
    fn r9_p1_08_and_p2_06_relative_provider_home_and_trailing_space_are_stable() {
        let base_cwd = PathBuf::from("/tmp/invoke-dir-a");
        let real_home = PathBuf::from("/tmp/fake-home");

        // Relative CODEX_HOME anchors to invocation cwd (never shifts after chdir).
        let rel = resolve_native_provider_home_with_env_and_cwd(
            "codex",
            &real_home,
            Some(&base_cwd),
            |k| (k == "CODEX_HOME").then(|| std::ffi::OsString::from("profile")),
        );
        assert_eq!(rel, PathBuf::from("/tmp/invoke-dir-a/profile"));

        // Nonblank path with trailing space is preserved verbatim (P2-06).
        let trailing = resolve_native_provider_home_with_env_and_cwd(
            "codex",
            &real_home,
            Some(&base_cwd),
            |k| (k == "CODEX_HOME").then(|| std::ffi::OsString::from("/tmp/profile-space ")),
        );
        assert_eq!(trailing, PathBuf::from("/tmp/profile-space "));

        // Whitespace-only env var still falls back to default home.
        let blank = resolve_native_provider_home_with_env_and_cwd(
            "codex",
            &real_home,
            Some(&base_cwd),
            |k| (k == "CODEX_HOME").then(|| std::ffi::OsString::from("   \t ")),
        );
        assert_eq!(blank, real_home.join(".codex"));
    }

    #[test]
    fn r9_p2_05_oversized_session_owner_exact_prefix_file_does_not_suppress_full_id_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let slug = crate::providers::claude_code::project_dir_key(&ws_canon);
        let pdir = home.join(".claude/projects").join(&slug);
        fs::create_dir_all(&pdir).unwrap();

        let prefix = "deadbeef";
        let full_sid = "deadbeef-1234-4567-89ab-cdef01234567";
        // Oversized `session-owner` line spanning across 256 KiB!
        let padding = "x".repeat(300 * 1024);
        fs::write(
            pdir.join(format!("{prefix}.jsonl")),
            format!("{{\"type\":\"session-owner\",\"pad\":\"{padding}\"}}\n"),
        )
        .unwrap();
        fs::write(
            pdir.join(format!("{full_sid}.jsonl")),
            format!(
                "{{\"type\":\"user\",\"sessionId\":\"{full_sid}\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"ok\"}}}}\n",
                ws_canon.display()
            ),
        )
        .unwrap();

        let proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: Some(prefix),
            skip_project_in: false,
        });
        assert!(proj.priority_resume_error().is_none());
        assert!(
            proj.seed_items()
                .iter()
                .any(|s| s.guest_session_id == full_sid && s.is_priority),
            "oversized stripped-only session-owner exact prefix file must not suppress full-ID resume"
        );

        // R10-P2-07: An oversized 300 KiB stripped `session-owner` line FOLLOWED BY
        // a real user record in the exact `<prefix>.jsonl` MUST still be recognized
        // as valid exact-match!
        fs::write(
            pdir.join(format!("{prefix}.jsonl")),
            format!(
                "{{\"type\":\"session-owner\",\"pad\":\"{padding}\"}}\n{{\"type\":\"user\",\"sessionId\":\"{prefix}\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"after-large-owner\"}}}}\n",
                ws_canon.display()
            ),
        )
        .unwrap();
        let proj_valid = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "claude",
            store_spec: ClaudeAdapter.session_store(),
            priority_resume_id: Some(prefix),
            skip_project_in: false,
        });
        assert!(
            proj_valid
                .seed_items()
                .iter()
                .any(|s| s.guest_session_id == prefix && s.is_priority),
            "exact-ID transcript with valid record after 300 KiB session-owner MUST keep exact priority"
        );
    }

    #[test]
    fn r10_p1_02_deferred_grok_retry_after_summary_fork_writes_into_active_fork() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = make_state_dir(tmp.path());
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let (host_group, _) = crate::providers::grok::group_dir_name(&ws_canon);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let orig_sid = "44444444-4444-4444-8444-444444444444";

        let mut proj = HostSessionProjection::prepare(ProjectionPrepareParams {
            state_dir: &state,
            real_home: &home,
            host_workspace: &ws_canon,
            agent_id: "grok",
            store_spec: GrokAdapter.session_store(),
            priority_resume_id: None,
            skip_project_in: true,
        });

        let orig_dir = home.join(".grok/sessions").join(&host_group).join(orig_sid);
        let upd_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/updates.jsonl");
        let sum_rel = format!(".grok/sessions/{guest_group}/{orig_sid}/summary.json");

        // 1. Blank initial `updates.jsonl` creates `PendingHostCreate`.
        let blank = b"\n";
        proj.apply_chunk(&make_chunk(
            "grok",
            SyncArtifactKind::Transcript,
            &upd_rel,
            1,
            0,
            blank,
            true,
        ))
        .unwrap();

        // 2. First materialized turn fails parent-directory sync after writing orig_dir/updates.jsonl.
        let turn1 = b"{\"type\":\"turn\",\"text\":\"deferred-turn1\"}\n";
        crate::cage_fs::inject_next_dir_sync_failure_under_prefix(&orig_dir);
        let err = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel,
                1,
                blank.len() as u64,
                turn1,
                true,
            ))
            .unwrap_err();
        assert!(err.to_string().contains("sync") || err.to_string().contains("create"));

        // 3 & 4. Native `summary.json` collision in `orig_dir` causes guest metadata
        //        to allocate and commit `fork1` (routing `orig_sid -> fork1`).
        fs::write(orig_dir.join("summary.json"), b"{\"title\":\"native\"}").unwrap();
        let sum_ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Metadata,
                &sum_rel,
                1,
                0,
                format!("{{\"session_id\":\"{orig_sid}\",\"title\":\"guest\"}}").as_bytes(),
                true,
            ))
            .expect("summary collision must fork cleanly");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(fork1_sum_path),
            ..
        } = sum_ack
        else {
            panic!("expected durable summary fork ack");
        };
        let fork1_dir = fork1_sum_path.parent().unwrap().to_path_buf();
        let fork1_sid = fork1_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_ne!(fork1_dir, orig_dir);
        assert_eq!(
            proj.session_fork_map.get(orig_sid).map(String::as_str),
            Some(fork1_sid.as_str())
        );

        // 5. Retry the identical deferred transcript batch: MUST discard superseded
        //    `orig_dir` pending entry and write physically into `fork1/updates.jsonl`!
        let retry_ack = proj
            .apply_chunk(&make_chunk(
                "grok",
                SyncArtifactKind::Transcript,
                &upd_rel,
                1,
                blank.len() as u64,
                turn1,
                true,
            ))
            .expect("deferred transcript retry must land in active fork1");
        let ProjectionApplyOutcome::Ack {
            durable: true,
            host_path: Some(upd_host_path),
            ..
        } = retry_ack
        else {
            panic!("expected durable transcript ack");
        };
        assert_eq!(
            upd_host_path,
            fork1_dir.join("updates.jsonl"),
            "R10-P1-02: retried deferred transcript MUST physically land in active fork1"
        );
        assert_eq!(fs::read(&upd_host_path).unwrap(), turn1);
        let tracked = proj.artifacts.get(&upd_rel).unwrap();
        assert_eq!(tracked.host_path, fork1_dir.join("updates.jsonl"));
        assert_eq!(tracked.host_session_id, fork1_sid);
        assert_eq!(tracked.rel_dirs, vec![host_group, fork1_sid]);
    }

    #[cfg(unix)]
    #[test]
    fn r10_p1_03_relative_provider_home_with_symlink_and_parent_dir_matches_kernel_semantics() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b_sub = tmp.path().join("b").join("sub");
        let profile_a = dir_a.join("profile");
        let profile_b = tmp.path().join("b").join("profile");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b_sub).unwrap();
        fs::create_dir_all(&profile_a).unwrap();
        fs::create_dir_all(&profile_b).unwrap();
        symlink(&dir_b_sub, dir_a.join("link")).unwrap();

        let real_home = tmp.path().join("home");
        let resolved =
            resolve_native_provider_home_with_env_and_cwd("codex", &real_home, Some(&dir_a), |k| {
                (k == "CODEX_HOME").then(|| std::ffi::OsString::from("link/../profile"))
            });
        let expected = fs::canonicalize(&profile_b).unwrap();
        assert_eq!(
            resolved, expected,
            "R10-P1-03: `link/../profile` from `/a` where `/a/link -> /b/sub` MUST resolve to `/b/profile`, never `/a/profile`"
        );
    }
}
