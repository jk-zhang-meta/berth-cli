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

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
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
    /// secondary fallback if shadow I/O is unavailable.
    fallback_header_bytes: Vec<u8>,
    last_acked_gen_off: Option<(u64, u64)>,
    codex_indexed: bool,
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
    filename: String,
    host_path: PathBuf,
    committed_bytes: Vec<u8>,
    committed_sha256: String,
    retry_key: String,
}

/// Host-authoritative session projection & live write-back state for one VM launch.
pub struct HostSessionProjection {
    real_home: PathBuf,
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
    artifacts: BTreeMap<String, TrackedArtifact>,
    pending_chunks: BTreeMap<(String, u64), PendingChunkBuffer>,
    pending_create_sync: BTreeMap<String, PendingCreateSync>,
    committed_host_paths: BTreeSet<PathBuf>,
}

impl HostSessionProjection {
    /// Plans and prepares the ephemeral guest projection directly from native
    /// host storage for `(agent_id, host_workspace)`.
    pub fn prepare(params: ProjectionPrepareParams<'_>) -> Self {
        let canonical_ws = canonical_workspace_path(params.host_workspace);
        let host_ws_norm = normalize_workspace_prefix(&canonical_ws.to_string_lossy());
        let codex_native_provider = detect_host_codex_model_provider(params.real_home);

        let shadow_dir = params.state_dir.join("projection-shadows").join(format!(
            "{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));

        let mut projection = Self {
            real_home: params.real_home.to_path_buf(),
            state_dir: params.state_dir.to_path_buf(),
            shadow_dir,
            host_workspace: canonical_ws.clone(),
            host_workspace_norm: host_ws_norm,
            agent_id: params.agent_id.to_string(),
            store_spec: params.store_spec,
            codex_native_provider,
            seeds: Vec::new(),
            resume_sid_remaps: BTreeMap::new(),
            artifacts: BTreeMap::new(),
            pending_chunks: BTreeMap::new(),
            pending_create_sync: BTreeMap::new(),
            committed_host_paths: BTreeSet::new(),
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

    /// Returns the ordered list of projected seed files to stream to guestd.
    #[must_use]
    pub fn seed_items(&self) -> &[ProjectedSeedFile] {
        &self.seeds
    }

    /// If `requested_sid` corresponded to a short prefix or a giant (`>16 MiB`)
    /// host transcript projected under a deterministic compact fork UUID, returns
    /// the terminal effective guest UUID (chasing multi-level chains cleanly).
    #[must_use]
    pub fn remap_resume_session_id(&self, requested_sid: &str) -> Option<&str> {
        let mut cur = requested_sid.trim();
        let mut remapped: Option<&str> = None;
        for _ in 0..8 {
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
        // Idempotent retry handling: if we already durably committed this exact
        // `(generation, end_offset)`, re-ACK without appending duplicate turns.
        if let Some(existing) = self.artifacts.get(rel_path)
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
                // Grok `summary.json`: rewrite `/workspace` -> host workspace and atomically replace.
                let host_bytes = rewrite_single_json_doc_to_host(
                    raw_bytes,
                    &self.store_spec,
                    &self.host_workspace_norm,
                )?;
                let rel_refs: Vec<&str> = dest.rel_dirs.iter().map(String::as_str).collect();
                let written = write_regular_file_under_anchor(
                    &dest.anchor_dir,
                    &rel_refs,
                    &dest.filename,
                    &host_bytes,
                    false,
                )
                .map_err(|e| VmError::SessionSync(format!("write metadata '{rel_path}': {e}")))?;
                let id = capture_file_identity(&written).ok();
                let entry = self
                    .artifacts
                    .entry(rel_path.to_string())
                    .or_insert_with(|| TrackedArtifact {
                        mode: ArtifactMode::GuestCreated,
                        anchor_dir: dest.anchor_dir,
                        rel_dirs: dest.rel_dirs,
                        filename: dest.filename,
                        host_path: written.clone(),
                        guest_committed: end_offset,
                        host_committed: host_bytes.len() as u64,
                        host_identity: id.clone(),
                        shadow_path: None,
                        fallback_header_bytes: Vec::new(),
                        last_acked_gen_off: Some((generation, end_offset)),
                        codex_indexed: false,
                    });
                entry.guest_committed = end_offset;
                entry.host_committed = host_bytes.len() as u64;
                entry.host_identity = id;
                entry.last_acked_gen_off = Some((generation, end_offset));
                self.committed_host_paths.insert(written.clone());
                return Ok(ProjectionApplyOutcome::Ack {
                    generation,
                    offset: end_offset,
                    durable: true,
                    host_path: Some(written),
                });
            }
            SyncArtifactKind::Attachment => {
                // Bounded immutable blob (Claude `tool-results/*`): create exclusively if absent.
                let rel_refs: Vec<&str> = dest.rel_dirs.iter().map(String::as_str).collect();
                let written = match write_regular_file_under_anchor(
                    &dest.anchor_dir,
                    &rel_refs,
                    &dest.filename,
                    raw_bytes,
                    true,
                ) {
                    Ok(p) => p,
                    Err(_) if dest.full_path.is_file() => dest.full_path.clone(),
                    Err(e) => {
                        return Err(VmError::SessionSync(format!(
                            "write attachment '{rel_path}': {e}"
                        )));
                    }
                };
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

        let is_new_codex_rollout =
            self.agent_id == "codex" && !self.artifacts.contains_key(rel_path);
        let codex_provider_rewrite =
            is_new_codex_rollout.then_some(self.codex_native_provider.as_str());
        let host_delta = transform_jsonl_bytes(
            effective_raw,
            &self.store_spec,
            "/workspace",
            &self.host_workspace_norm,
            codex_provider_rewrite,
        );

        // Acquire per-artifact advisory lock under `<state_dir>/session-locks/`.
        let _lock = acquire_host_session_lock(&self.state_dir, &self.agent_id, &dest.full_path)?;

        // Branch 1: Already-tracked artifact (projected from host or created earlier this launch).
        if let Some(mut existing) = self.artifacts.remove(rel_path) {
            let res = self.commit_existing_transcript(
                rel_path,
                &mut existing,
                generation,
                effective_start,
                end_offset,
                &host_delta,
                &dest,
            );
            let final_path = existing.host_path.clone();
            let sid_for_codex = if self.agent_id == "codex" {
                extract_codex_sid_from_rollout_filename(&existing.filename)
            } else {
                dest.session_id.clone()
            };
            let should_index_codex = self.agent_id == "codex" && !existing.codex_indexed;
            let wrote_host = matches!(res, Ok(true));
            if wrote_host
                && should_index_codex
                && try_index_new_codex_host_rollout(
                    &self.real_home,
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

        let retry_key = make_create_retry_key(generation, effective_start, &host_delta);
        let (actual_filename, written_path, committed_bytes) = self
            .create_exclusive_or_fork_with_sync_retry(
                rel_path,
                &dest.anchor_dir,
                &dest.rel_dirs,
                &dest.filename,
                &host_delta,
                &retry_key,
                true,
                true,
                "create native host transcript",
            )?;

        let id = capture_file_identity(&written_path).ok();
        let indexed_sid = if self.agent_id == "codex" {
            extract_codex_sid_from_rollout_filename(&actual_filename)
        } else {
            dest.session_id.clone()
        };
        let codex_indexed = if self.agent_id == "codex" {
            try_index_new_codex_host_rollout(
                &self.real_home,
                &indexed_sid,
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
                rel_dirs: dest.rel_dirs,
                filename: actual_filename,
                host_path: written_path.clone(),
                guest_committed: end_offset,
                host_committed: committed_bytes.len() as u64,
                host_identity: id,
                shadow_path,
                fallback_header_bytes: extract_first_jsonl_line_bounded(&committed_bytes),
                last_acked_gen_off: Some((generation, end_offset)),
                codex_indexed,
            },
        );
        self.committed_host_paths.insert(written_path.clone());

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
        label: &str,
    ) -> Result<(String, PathBuf, Vec<u8>), VmError> {
        // 1. Check whether a previous attempt for this exact immutable batch wrote
        //    its file (primary or fork) to disk and failed ONLY on parent-dir fsync!
        if let Some(resumed) =
            self.try_resume_pending_create_sync(rel_path, anchor_dir, rel_dirs, retry_key)?
        {
            return Ok(resumed);
        }

        let rel_refs: Vec<&str> = rel_dirs.iter().map(String::as_str).collect();
        let mut target_dir = anchor_dir.to_path_buf();
        for seg in rel_dirs {
            target_dir.push(seg);
        }

        let record_if_written =
            |store: &mut BTreeMap<String, PendingCreateSync>, fname: &str, bytes: &[u8]| {
                let full_path = target_dir.join(fname);
                let sha = sha256_bytes_hex(bytes);
                if capture_file_identity(&full_path)
                    .is_ok_and(|id| id.len == bytes.len() as u64 && id.full_sha256 == sha)
                {
                    store.insert(
                        rel_path.to_string(),
                        PendingCreateSync {
                            filename: fname.to_string(),
                            host_path: full_path,
                            committed_bytes: bytes.to_vec(),
                            committed_sha256: sha,
                            retry_key: retry_key.to_string(),
                        },
                    );
                }
            };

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
                let fork_bytes = if allow_codex_fork_rewrite && self.agent_id == "codex" {
                    let fork_sid = extract_codex_sid_from_rollout_filename(&fork_name);
                    rewrite_codex_session_meta_id(input_bytes, &fork_sid)
                } else {
                    input_bytes.to_vec()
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
                        record_if_written(&mut self.pending_create_sync, &fork_name, &fork_bytes);
                        Err(VmError::SessionSync(format!(
                            "{label} fork '{rel_path}': {fork_err}"
                        )))
                    }
                }
            }
            Err(err) => {
                record_if_written(
                    &mut self.pending_create_sync,
                    preferred_filename,
                    input_bytes,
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
    ) -> Result<bool, VmError> {
        // If stripping non-portable records (such as Claude `session-owner`) produced
        // an empty host delta on a contiguous append, advance the guest cursor cleanly
        // WITHOUT writing to the host or materializing a lazy compact fork!
        if host_delta.is_empty() && start_offset == existing.guest_committed {
            existing.guest_committed = end_offset;
            existing.last_acked_gen_off = Some((generation, end_offset));
            return Ok(false);
        }

        // Resolve any matching pending fork/materialization creation BEFORE
        // branching on original-file identity so restoring the original file
        // between a failed parent-dir sync and retry NEVER bypasses the already-
        // created fork to append a duplicate turn onto the original!
        let retry_key = make_create_retry_key(generation, start_offset, host_delta);
        if let Some((actual_name, path, committed)) = self.try_resume_pending_create_sync(
            rel_path,
            &existing.anchor_dir,
            &existing.rel_dirs,
            &retry_key,
        )? {
            existing.filename = actual_name;
            existing.host_path = path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&path).ok();
            existing.shadow_path = self.write_shadow_copy(&existing.filename, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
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
            let (fname, path, committed) = self.create_exclusive_or_fork_with_sync_retry(
                rel_path,
                &existing.anchor_dir,
                &existing.rel_dirs,
                &existing.filename,
                &combined,
                &retry_key,
                true,
                false,
                "materialize compact fork on host",
            )?;
            existing.filename = fname;
            existing.host_path = path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&path).ok();
            existing.shadow_path = self.write_shadow_copy(&existing.filename, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            *materialized = true;
            compact_guest_bytes.clear();
            compact_guest_bytes.shrink_to_fit();
            return Ok(true);
        }

        // Case 2: Guest truncated or replaced a tracked file (`start_offset == 0` when
        // `guest_committed > 0`). NEVER clobber existing host history — fork cleanly!
        if start_offset == 0 && existing.guest_committed > 0 {
            let fork_name = make_conflict_fork_filename(&existing.filename);
            let fork_bytes = if self.agent_id == "codex" {
                let fork_sid = extract_codex_sid_from_rollout_filename(&fork_name);
                let normalized = transform_jsonl_bytes(
                    host_delta,
                    &self.store_spec,
                    "/workspace",
                    &self.host_workspace_norm,
                    Some(&self.codex_native_provider),
                );
                rewrite_codex_session_meta_id(&normalized, &fork_sid)
            } else {
                host_delta.to_vec()
            };
            let retry_key = make_create_retry_key(generation, start_offset, host_delta);
            let (actual_name, fork_path, committed) = self
                .create_exclusive_or_fork_with_sync_retry(
                    rel_path,
                    &existing.anchor_dir,
                    &existing.rel_dirs,
                    &fork_name,
                    &fork_bytes,
                    &retry_key,
                    false,
                    false,
                    "write truncation fork",
                )?;
            existing.filename = actual_name;
            existing.host_path = fork_path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&fork_path).ok();
            existing.shadow_path = self.write_shadow_copy(&existing.filename, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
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
            // Preserve BOTH the external host changes AND the full guest conversation
            // history in a self-contained sibling conflict fork!
            let fork_name = make_conflict_fork_filename(&existing.filename);
            let mut fork_bytes =
                self.reconstruct_host_prefix_for_fork(existing, live_id.as_ref(), &fork_name);
            fork_bytes.extend_from_slice(host_delta);
            if self.agent_id == "codex" {
                let fork_sid = extract_codex_sid_from_rollout_filename(&fork_name);
                fork_bytes = rewrite_codex_session_meta_id(&fork_bytes, &fork_sid);
            }
            let retry_key = make_create_retry_key(generation, start_offset, host_delta);
            let (actual_name, fork_path, committed) = self
                .create_exclusive_or_fork_with_sync_retry(
                    rel_path,
                    &existing.anchor_dir,
                    &existing.rel_dirs,
                    &fork_name,
                    &fork_bytes,
                    &retry_key,
                    false,
                    false,
                    "write conflict fork after external host edit",
                )?;
            existing.filename = actual_name;
            existing.host_path = fork_path.clone();
            existing.guest_committed = end_offset;
            existing.host_committed = committed.len() as u64;
            existing.host_identity = capture_file_identity(&fork_path).ok();
            existing.shadow_path = self.write_shadow_copy(&existing.filename, &committed);
            existing.fallback_header_bytes = extract_first_jsonl_line_bounded(&committed);
            existing.last_acked_gen_off = Some((generation, end_offset));
            existing.codex_indexed = false;
            return Ok(true);
        }

        let mut wrote = false;
        if !host_delta.is_empty() {
            let rel_refs: Vec<&str> = existing.rel_dirs.iter().map(String::as_str).collect();
            let new_len = append_regular_file_under_anchor(
                &existing.anchor_dir,
                &rel_refs,
                &existing.filename,
                host_delta,
            )
            .map_err(|e| {
                VmError::SessionSync(format!(
                    "anchored append to host transcript '{}': {e}",
                    existing.filename
                ))
            })?;
            existing.host_committed = new_len;
            existing.host_identity = capture_file_identity(&existing.host_path).ok();
            if let Some(ref shadow) = existing.shadow_path {
                append_shadow_bytes(shadow, host_delta);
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
        let projects_root = self.real_home.join(".claude").join("projects");
        if !is_real_dir(&projects_root) {
            return;
        }
        let slug = project_dir_key(&self.host_workspace);
        let pdir = projects_root.join(&slug);
        if !is_real_dir(&pdir) {
            return;
        }

        let mut candidates: Vec<(bool, SystemTime, String, PathBuf, u64)> = Vec::new();
        let Ok(entries) = fs::read_dir(&pdir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.starts_with('.') || !fname.ends_with(".jsonl") || fname.starts_with("agent-") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_safe_session_segment(stem) {
                continue;
            }
            // Verify exact workspace match when `cwd` is present (since `project_dir_key`
            // maps `/` and `-` identically and can collide across sibling paths).
            if !claude_jsonl_matches_exact_workspace(&path, &self.host_workspace_norm) {
                continue;
            }
            let is_priority = priority_resume_id.is_some_and(|p| p.trim() == stem);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            candidates.push((is_priority, mtime, stem.to_string(), path, meta.len()));
        }

        // Support unambiguous prefix matching for `--resume <short-prefix>` when no exact ID matches.
        let requested_prefix = priority_resume_id.map(str::trim).filter(|s| !s.is_empty());
        let mut prefix_matched_sid: Option<String> = None;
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
            }
        }

        // Promote the ENTIRE multi-generation deterministic compact-fork chain
        // starting from the resolved full SID (e.g. giant A -> giant B -> materialized C)
        // BEFORE applying the 40-session cap or `only_priority` filtering!
        let resolved_requested_sid = prefix_matched_sid.as_deref().or(requested_prefix);
        let mut chain_cur = resolved_requested_sid.map(str::to_string);
        for _ in 0..8 {
            let Some(cur) = chain_cur else { break };
            let next_fork = deterministic_compact_fork_uuid("claude", &cur);
            if next_fork == cur {
                break;
            }
            for c in &mut candidates {
                if c.2 == next_fork {
                    c.0 = true;
                }
            }
            chain_cur = Some(next_fork);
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
        for (is_priority, mtime, sid, host_path, host_len) in candidates {
            if only_priority && !is_priority {
                continue;
            }
            if !is_priority && projected_sessions >= MAX_PROJECTED_SESSIONS {
                break;
            }
            let mtime_secs = system_time_to_unix_secs(mtime);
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
                let Ok(raw) = fs::read(&host_path) else {
                    continue;
                };
                if raw.len() as u64 != host_len {
                    continue;
                }
                let guest_bytes = transform_jsonl_bytes(
                    &raw,
                    &self.store_spec,
                    &self.host_workspace_norm,
                    "/workspace",
                    None,
                );
                if guest_bytes.is_empty() {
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
                let id = capture_file_identity(&host_path).ok();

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
                        host_committed: host_len,
                        host_identity: id,
                        shadow_path: self.write_shadow_copy(&guest_rel, &raw),
                        fallback_header_bytes: extract_first_jsonl_line_bounded(&raw),
                        last_acked_gen_off: None,
                        codex_indexed: false,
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
                // Background-only compaction uses a distinct deterministic fork namespace
                // (`"claude-bg"`) so an older materialized 4 MiB background fork can NEVER
                // shadow a later explicit `--resume <sid>` after the original log grew >16 MiB.
                let fork_ns = claude_compact_fork_namespace(
                    effective_same_sid_max,
                    self.store_spec.same_sid_max_bytes,
                );
                let fork_sid = deterministic_compact_fork_uuid(fork_ns, &sid);
                let guest_rel = format!(".claude/projects/-workspace/{fork_sid}.jsonl");
                let fork_host_path = pdir.join(format!("{fork_sid}.jsonl"));

                // If a materialized compact fork already exists on the host (from a prior
                // session that resumed this giant log), do NOT emit a duplicate seed or
                // overwrite its DirectSameSid tracker — simply map `orig_sid -> fork_sid`!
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
                    continue;
                };
                if compact_guest_bytes.is_empty()
                    || (!is_protected_primary
                        && total_bytes.saturating_add(compact_guest_bytes.len() as u64)
                            > MAX_PROJECTED_TOTAL_BYTES)
                {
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
        // within the remaining `MAX_PROJECTED_TOTAL_BYTES` (160 MiB) budget so
        // sidecars can never starve primary transcripts or exhaust the 256 MiB tmpfs.
        for (sid, max_file_bytes) in deferred_subagents {
            self.prepare_claude_subagents(&projects_root, &slug, &sid, max_file_bytes, total_bytes);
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
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() == 0
                || meta.len() > max_file_bytes
            {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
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
            let mtime_secs = meta.modified().ok().and_then(system_time_to_unix_secs);
            let id = capture_file_identity(&path).ok();

            self.artifacts.insert(
                guest_rel.clone(),
                TrackedArtifact {
                    mode: ArtifactMode::DirectSameSid,
                    anchor_dir: projects_root.to_path_buf(),
                    rel_dirs: vec![slug.to_string(), sid.to_string(), "subagents".to_string()],
                    filename: fname.to_string(),
                    host_path: path,
                    guest_committed: guest_len,
                    host_committed: meta.len(),
                    host_identity: id,
                    shadow_path: self.write_shadow_copy(&guest_rel, &raw),
                    fallback_header_bytes: extract_first_jsonl_line_bounded(&raw),
                    last_acked_gen_off: None,
                    codex_indexed: false,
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
        host_len: u64,
        mtime: SystemTime,
        target_max_bytes: u64,
    ) -> Option<(String, Vec<u8>)> {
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
        let sessions_root = self.real_home.join(".codex").join("sessions");
        if !is_real_dir(&sessions_root) {
            return;
        }

        struct CodexCandidate {
            is_priority: bool,
            mtime: SystemTime,
            sid: String,
            rel_dirs: Vec<String>,
            filename: String,
            host_path: PathBuf,
            host_len: u64,
        }
        let mut candidates: Vec<CodexCandidate> = Vec::new();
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
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() == 0
                || meta.len() > self.store_spec.same_sid_max_bytes
            {
                continue;
            }
            let Some((sid, rollout_cwd)) = inspect_codex_rollout_meta(path) else {
                continue;
            };
            if normalize_workspace_prefix(&rollout_cwd) != self.host_workspace_norm {
                continue;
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
            let is_priority = priority_resume_id.is_some_and(|p| p.trim() == sid);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            candidates.push(CodexCandidate {
                is_priority,
                mtime,
                sid,
                rel_dirs: parts,
                filename,
                host_path: path.to_path_buf(),
                host_len: meta.len(),
            });
        }

        let requested_prefix = priority_resume_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(req) = requested_prefix
            && !candidates.iter().any(|c| c.is_priority)
        {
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
            }
        }

        candidates.sort_by(|a, b| {
            b.is_priority
                .cmp(&a.is_priority)
                .then_with(|| b.mtime.cmp(&a.mtime))
                .then_with(|| a.sid.cmp(&b.sid))
        });

        let mut projected = 0usize;
        for CodexCandidate {
            is_priority,
            mtime,
            sid,
            rel_dirs,
            filename,
            host_path,
            host_len,
        } in candidates
        {
            if only_priority && !is_priority {
                continue;
            }
            if !is_priority && projected >= MAX_PROJECTED_SESSIONS {
                break;
            }
            let Ok(raw) = fs::read(&host_path) else {
                continue;
            };
            if raw.len() as u64 != host_len {
                continue;
            }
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
                continue;
            }
            let guest_rel = format!(".codex/sessions/{}/{}", rel_dirs.join("/"), filename);
            let guest_len = guest_bytes.len() as u64;
            let sha = sha256_bytes_hex(&guest_bytes);
            let id = capture_file_identity(&host_path).ok();

            self.artifacts.insert(
                guest_rel.clone(),
                TrackedArtifact {
                    mode: ArtifactMode::DirectSameSid,
                    anchor_dir: sessions_root.clone(),
                    rel_dirs,
                    filename,
                    host_path,
                    guest_committed: guest_len,
                    host_committed: host_len,
                    host_identity: id,
                    shadow_path: self.write_shadow_copy(&guest_rel, &raw),
                    fallback_header_bytes: extract_first_jsonl_line_bounded(&raw),
                    last_acked_gen_off: None,
                    codex_indexed: true,
                },
            );
            self.seeds.push(ProjectedSeedFile {
                guest_rel_path: guest_rel,
                payload: guest_bytes,
                sha256_hex: sha,
                mtime_secs: system_time_to_unix_secs(mtime),
                is_priority,
                source_session_id: sid.clone(),
                guest_session_id: sid,
            });
            *total_bytes = total_bytes.saturating_add(guest_len);
            projected += 1;
        }
    }

    fn prepare_grok(
        &mut self,
        priority_resume_id: Option<&str>,
        only_priority: bool,
        total_bytes: &mut u64,
    ) {
        let sessions_root = self.real_home.join(".grok").join("sessions");
        if !is_real_dir(&sessions_root) {
            return;
        }
        let (host_group, _) = crate::providers::grok::group_dir_name(&self.host_workspace);
        let (guest_group, _) = crate::providers::grok::group_dir_name(Path::new("/workspace"));
        let group_dir = sessions_root.join(&host_group);
        if !is_real_dir(&group_dir) {
            return;
        }

        let mut sdirs: Vec<(bool, SystemTime, String, PathBuf)> = Vec::new();
        let Ok(entries) = fs::read_dir(&group_dir) else {
            return;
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
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() == 0
                || meta.len() > self.store_spec.same_sid_max_bytes
            {
                continue;
            }
            let is_priority = priority_resume_id.is_some_and(|p| p.trim() == sid);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            sdirs.push((is_priority, mtime, sid.to_string(), path));
        }

        let requested_prefix = priority_resume_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(req) = requested_prefix
            && !sdirs.iter().any(|c| c.0)
        {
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
            }
        }

        sdirs.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut projected = 0usize;
        for (is_priority, mtime, sid, sdir) in sdirs {
            if only_priority && !is_priority {
                continue;
            }
            if !is_priority && projected >= MAX_PROJECTED_SESSIONS {
                break;
            }
            for fname in ["updates.jsonl", "chat_history.jsonl", "summary.json"] {
                let path = sdir.join(fname);
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink()
                    || !meta.is_file()
                    || meta.len() == 0
                    || meta.len() > self.store_spec.same_sid_max_bytes
                {
                    continue;
                }
                let Ok(raw) = fs::read(&path) else {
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
                    continue;
                }
                let guest_rel = format!(".grok/sessions/{guest_group}/{sid}/{fname}");
                let guest_len = guest_bytes.len() as u64;
                let sha = sha256_bytes_hex(&guest_bytes);
                let id = capture_file_identity(&path).ok();

                self.artifacts.insert(
                    guest_rel.clone(),
                    TrackedArtifact {
                        mode: ArtifactMode::DirectSameSid,
                        anchor_dir: sessions_root.clone(),
                        rel_dirs: vec![host_group.clone(), sid.clone()],
                        filename: fname.to_string(),
                        host_path: path,
                        guest_committed: guest_len,
                        host_committed: meta.len(),
                        host_identity: id,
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
        fork_name: &str,
    ) -> Vec<u8> {
        // 1. Fast path for external append: read `[0..host_committed]` directly
        //    from `existing.host_path` and verify FULL SHA-256 == `prev.full_sha256`.
        if existing.host_committed > 0
            && existing.host_committed <= MAX_HOST_TRANSCRIPT_BYTES
            && let (Some(prev), Some(live)) = (existing.host_identity.as_ref(), live_id)
            && live.len >= existing.host_committed
            && let Ok(mut f) = File::open(&existing.host_path)
        {
            let mut prefix = vec![0u8; existing.host_committed as usize];
            if f.read_exact(&mut prefix).is_ok() && sha256_bytes_hex(&prefix) == prev.full_sha256 {
                return prefix;
            }
        }
        // 2. Full history recovery after external host truncation / deletion /
        //    rewrite: load the verified pre-divergence committed transcript from
        //    our private per-launch shadow copy!
        if let Some(ref shadow) = existing.shadow_path
            && let Ok(bytes) = fs::read(shadow)
            && !bytes.is_empty()
        {
            let sha_ok = existing
                .host_identity
                .as_ref()
                .is_none_or(|prev| sha256_bytes_hex(&bytes) == prev.full_sha256);
            if sha_ok {
                return bytes;
            }
        }
        if !existing.fallback_header_bytes.is_empty() {
            return existing.fallback_header_bytes.clone();
        }
        if self.agent_id == "codex" {
            // Synthesize a valid Codex `session_meta` header if external truncation
            // destroyed the original file and shadow/header were unavailable.
            let fork_sid = extract_codex_sid_from_rollout_filename(fork_name);
            let now_iso = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let meta = serde_json::json!({
                "type": "session_meta",
                "timestamp": now_iso,
                "payload": {
                    "id": fork_sid,
                    "session_id": fork_sid,
                    "cwd": self.host_workspace_norm,
                    "timestamp": now_iso,
                    "originator": "codex_cli_rs",
                    "source": "cli",
                    "model_provider": self.codex_native_provider,
                }
            });
            if let Ok(mut line) = serde_json::to_vec(&meta) {
                line.push(b'\n');
                return line;
            }
        }
        Vec::new()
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
                let anchor_dir = self.real_home.join(".claude").join("projects");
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
                            session_id: stem.to_string(),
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
                            session_id: (*sid).to_string(),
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
                            session_id: (*sid).to_string(),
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
                let anchor_dir = self.real_home.join(".codex").join("sessions");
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
                            session_id: sid,
                        })
                    }
                    _ => Err(VmError::SessionSync(format!(
                        "disallowed Codex host write-back path '{guest_rel_path}'"
                    ))),
                }
            }
            "grok" => {
                let anchor_dir = self.real_home.join(".grok").join("sessions");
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
                            session_id: (*sid).to_string(),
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

fn append_shadow_bytes(shadow_path: &Path, delta: &[u8]) {
    use std::io::Write as _;
    if let Ok(mut f) = fs::OpenOptions::new().append(true).open(shadow_path) {
        let _ = f.write_all(delta);
    }
}

#[derive(Debug, Clone)]
struct AuthorizedHostDest {
    anchor_dir: PathBuf,
    rel_dirs: Vec<String>,
    filename: String,
    full_path: PathBuf,
    session_id: String,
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
    let cfg_path = real_home.join(".codex").join("config.toml");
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

fn try_index_new_codex_host_rollout(
    real_home: &Path,
    session_id: &str,
    rollout_path: &Path,
    host_workspace: &Path,
) -> bool {
    crate::providers::codex::register_host_thread_if_missing(
        real_home,
        session_id,
        rollout_path,
        host_workspace,
    )
    .unwrap_or(false)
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
}

fn is_already_exists_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::AlreadyExists)
    })
}

fn make_create_retry_key(generation: u64, start_offset: u64, delta: &[u8]) -> String {
    format!("{generation}:{start_offset}:{}", sha256_bytes_hex(delta))
}
