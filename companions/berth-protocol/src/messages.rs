//! Typed control and lifecycle messages serialized as size-capped compact JSON.
//!
//! Sensitive credentials (`session_token`, `ssh_private_key_openssh`) are
//! unconditionally redacted in [`fmt::Debug`] formatting.

use std::collections::BTreeMap;
use std::fmt;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::frame::{ChannelKind, Frame, FrameFlags, ProtocolError};

/// Maximum serialized compact JSON size for a [`ControlEnvelope`] (256 KiB).
pub const MAX_CONTROL_JSON_BYTES: usize = 256 * 1024;

const REDACTED: &str = "[REDACTED]";

/// Top-level control message wrapper carrying a caller-assigned correlation ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEnvelope {
    pub id: u64,
    pub payload: ControlMessage,
}

impl ControlEnvelope {
    /// Creates a new envelope with the given correlation ID and payload.
    #[must_use]
    pub fn new(id: u64, payload: ControlMessage) -> Self {
        Self { id, payload }
    }

    /// Serializes the envelope into compact JSON, enforcing [`MAX_CONTROL_JSON_BYTES`].
    pub fn encode_json_bytes(&self) -> Result<Bytes, ProtocolError> {
        let encoded = serde_json::to_vec(self)?;
        if encoded.len() > MAX_CONTROL_JSON_BYTES {
            return Err(ProtocolError::ControlMessageTooLarge {
                len: encoded.len(),
                max: MAX_CONTROL_JSON_BYTES,
            });
        }
        Ok(Bytes::from(encoded))
    }

    /// Decodes a [`ControlEnvelope`] from compact JSON, enforcing
    /// [`MAX_CONTROL_JSON_BYTES`] before invoking the JSON parser.
    pub fn decode_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_CONTROL_JSON_BYTES {
            return Err(ProtocolError::ControlMessageTooLarge {
                len: bytes.len(),
                max: MAX_CONTROL_JSON_BYTES,
            });
        }
        let envelope = serde_json::from_slice(bytes)?;
        Ok(envelope)
    }

    /// Encodes this envelope into a wire [`Frame`] on the chosen channel.
    pub fn to_frame(
        &self,
        channel: ChannelKind,
        flags: FrameFlags,
        stream_id: u32,
        seq: u64,
    ) -> Result<Frame, ProtocolError> {
        let payload = self.encode_json_bytes()?;
        Frame::new(channel, flags, stream_id, seq, payload)
    }

    /// Decodes a [`ControlEnvelope`] from a wire [`Frame`]'s payload.
    pub fn from_frame(frame: &Frame) -> Result<Self, ProtocolError> {
        Self::decode_json_bytes(&frame.payload)
    }
}

/// Two-phase cache coherence barrier phase for host-mounted workstation trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BarrierPhase {
    PreDrain,
    PostInvalidate,
}

/// Read-only workflow asset file projected into the guest (rules, skills, agents;
/// strictly zero credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedAssetFile {
    pub rel_path: String,
    pub sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    pub data_b64: String,
}

/// Classification of persisted provider session artifacts synchronized out of the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncArtifactKind {
    Transcript,
    Metadata,
    Database,
    Attachment,
    Tombstone,
}

/// Typed control and lifecycle messages spanning all Micro-VM subsystems.
///
/// Struct variants are retained directly (rather than boxed) for ergonomic
/// pattern matching across `berth-vmhost`, `berth-guestd`, and `berth-bridge`.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello {
        protocol_version: u16,
        vm_epoch: u64,
        account_key: String,
        client_nonce: String,
    },
    HelloAck {
        vm_epoch: u64,
        guest_version: String,
        capabilities: Vec<String>,
    },
    StartSession {
        session_id: String,
        agent: String,
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        guest_cwd: String,
        term: String,
        cols: u16,
        rows: u16,
        workstation_enabled: bool,
        read_only_workspace: bool,
        prompt_file_path: Option<String>,
        prompt_content: Option<String>,
        gateway_loopback_port: u16,
        session_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timezone: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
        #[serde(default)]
        strict_region: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workstation_host_os: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workstation_host_arch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workstation_shell: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workstation_mode: Option<String>,
        /// Relative directory under `/home/dev` (allowlisted by guestd, e.g.
        /// `.claude/projects`, `.codex/sessions`, `.grok/sessions`) backed by a
        /// per-session ephemeral `tmpfs` mount for host-authoritative session
        /// projection (`session-projection-v1`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ephemeral_session_mount_relpath: Option<String>,
    },
    SessionStarted {
        session_id: String,
        pid: u32,
    },
    PtyResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    SessionSignal {
        session_id: String,
        signal: i32,
    },
    CancelSession {
        session_id: String,
    },
    SessionExited {
        session_id: String,
        exit_code: i32,
        signal: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stderr: Option<String>,
    },
    MountGrant {
        session_id: String,
        mount_id: String,
        mount_point: String,
        export_name: String,
        read_only: bool,
        ssh_user: String,
        ssh_private_key_openssh: String,
        ssh_host_pubkey_openssh: String,
    },
    MountGrantAck {
        session_id: String,
        mount_id: String,
        ok: bool,
        error: Option<String>,
    },
    RevokeGrant {
        session_id: String,
        mount_id: String,
        force_abort_fuse: bool,
    },
    RevokeGrantAck {
        session_id: String,
        mount_id: String,
        aborted: bool,
    },
    WorkstationBarrier {
        session_id: String,
        phase: BarrierPhase,
        changed_paths: Vec<String>,
        overflow_subtree: Option<String>,
    },
    BarrierAck {
        session_id: String,
        seq: u64,
    },
    StatusSnapshot {
        schema_version: u32,
        session_id: String,
        lease_generation: u64,
        sequence: u64,
        updated_at_unix: i64,
        expires_at_unix: Option<i64>,
        stale: bool,
        account_label: String,
        workspace_label: String,
        platform: String,
        account_type: String,
        auth_mode: String,
        payload_json: serde_json::Value,
    },
    InboxDeliver {
        session_id: String,
        file_id: String,
        filename: String,
        sha256_hex: String,
        size_bytes: u64,
        mime: String,
        data_b64: String,
    },
    InboxDeliverAck {
        session_id: String,
        guest_path: String,
        ok: bool,
        error: Option<String>,
    },
    InboxPurge {
        session_id: String,
    },
    WorkflowAssetSync {
        session_id: String,
        generation: u64,
        files: Vec<SyncedAssetFile>,
        /// Explicit completeness indicator for `berth-guestd` stale-file pruning:
        /// - `Some(false)`: complete generation; stale previously-managed files may be pruned.
        /// - `Some(true)`: truncated/incomplete generation; NEVER prune previously-managed files.
        /// - `None` (legacy `87434fb` sender or stripped by legacy `87434fb` relay):
        ///   completeness is unknown -> fail closed and NEVER prune previously-managed files!
        #[serde(default, skip_serializing_if = "Option::is_none")]
        truncated: Option<bool>,
    },
    SeedHomeFileChunk {
        session_id: String,
        rel_path: String,
        offset: u64,
        total_bytes: u64,
        sha256_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtime_secs: Option<i64>,
        data_b64: String,
        eof: bool,
    },
    SeedHomeFileAck {
        session_id: String,
        rel_path: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    SessionSyncRequest {
        account_key: String,
        provider: String,
        since_generation: u64,
    },
    SessionSyncChunk {
        account_key: String,
        provider: String,
        kind: SyncArtifactKind,
        rel_path: String,
        generation: u64,
        offset: u64,
        total_bytes: Option<u64>,
        sha256_hex: String,
        data_b64: String,
        eof: bool,
    },
    SessionSyncAck {
        generation: u64,
        offset: u64,
        durable: bool,
    },
    /// Opens a live per-session phantom write-back watcher on
    /// `ChannelKind::SessionSync` (`session-projection-v1`).
    SessionProjectionWatch {
        session_id: String,
        account_key: String,
        provider: String,
    },
    /// Confirms the guest live watcher is armed and seeded baselines are active.
    SessionProjectionReady {
        session_id: String,
        baseline_files: u32,
    },
    /// Confirms final post-exit scan, delta transfer, and host durable ACKs
    /// completed before phantom staging cleanup and `SessionExited`.
    SessionProjectionDrained {
        session_id: String,
        synced_chunks: u64,
        synced_files: u32,
    },
    Shutdown {
        grace_ms: u64,
        fstrim: bool,
    },
    Error {
        code: String,
        message: String,
    },
}

impl ControlMessage {
    /// Returns the target `session_id` for any session-scoped control message.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        match self {
            Self::StartSession { session_id, .. }
            | Self::SessionStarted { session_id, .. }
            | Self::PtyResize { session_id, .. }
            | Self::SessionSignal { session_id, .. }
            | Self::CancelSession { session_id }
            | Self::SessionExited { session_id, .. }
            | Self::MountGrant { session_id, .. }
            | Self::MountGrantAck { session_id, .. }
            | Self::RevokeGrant { session_id, .. }
            | Self::RevokeGrantAck { session_id, .. }
            | Self::WorkstationBarrier { session_id, .. }
            | Self::BarrierAck { session_id, .. }
            | Self::StatusSnapshot { session_id, .. }
            | Self::InboxDeliver { session_id, .. }
            | Self::InboxDeliverAck { session_id, .. }
            | Self::InboxPurge { session_id }
            | Self::WorkflowAssetSync { session_id, .. }
            | Self::SeedHomeFileChunk { session_id, .. }
            | Self::SeedHomeFileAck { session_id, .. }
            | Self::SessionProjectionWatch { session_id, .. }
            | Self::SessionProjectionReady { session_id, .. }
            | Self::SessionProjectionDrained { session_id, .. } => Some(session_id.as_str()),
            Self::Hello { .. }
            | Self::HelloAck { .. }
            | Self::SessionSyncRequest { .. }
            | Self::SessionSyncChunk { .. }
            | Self::SessionSyncAck { .. }
            | Self::Shutdown { .. }
            | Self::Error { .. } => None,
        }
    }
}

impl fmt::Debug for ControlMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello {
                protocol_version,
                vm_epoch,
                account_key,
                client_nonce,
            } => f
                .debug_struct("Hello")
                .field("protocol_version", protocol_version)
                .field("vm_epoch", vm_epoch)
                .field("account_key", account_key)
                .field("client_nonce", client_nonce)
                .finish(),
            Self::HelloAck {
                vm_epoch,
                guest_version,
                capabilities,
            } => f
                .debug_struct("HelloAck")
                .field("vm_epoch", vm_epoch)
                .field("guest_version", guest_version)
                .field("capabilities", capabilities)
                .finish(),
            Self::StartSession {
                session_id,
                agent,
                argv,
                env,
                guest_cwd,
                term,
                cols,
                rows,
                workstation_enabled,
                read_only_workspace,
                prompt_file_path,
                prompt_content,
                gateway_loopback_port,
                session_token: _,
                timezone,
                locale,
                strict_region,
                workstation_host_os,
                workstation_host_arch,
                workstation_shell,
                workstation_mode,
                ephemeral_session_mount_relpath,
            } => f
                .debug_struct("StartSession")
                .field("session_id", session_id)
                .field("agent", agent)
                .field("argv", argv)
                .field("env", env)
                .field("guest_cwd", guest_cwd)
                .field("term", term)
                .field("cols", cols)
                .field("rows", rows)
                .field("workstation_enabled", workstation_enabled)
                .field("read_only_workspace", read_only_workspace)
                .field("prompt_file_path", prompt_file_path)
                .field("prompt_content", prompt_content)
                .field("gateway_loopback_port", gateway_loopback_port)
                .field("session_token", &REDACTED)
                .field("timezone", timezone)
                .field("locale", locale)
                .field("strict_region", strict_region)
                .field("workstation_host_os", workstation_host_os)
                .field("workstation_host_arch", workstation_host_arch)
                .field("workstation_shell", workstation_shell)
                .field("workstation_mode", workstation_mode)
                .field(
                    "ephemeral_session_mount_relpath",
                    ephemeral_session_mount_relpath,
                )
                .finish(),
            Self::SessionStarted { session_id, pid } => f
                .debug_struct("SessionStarted")
                .field("session_id", session_id)
                .field("pid", pid)
                .finish(),
            Self::PtyResize {
                session_id,
                cols,
                rows,
            } => f
                .debug_struct("PtyResize")
                .field("session_id", session_id)
                .field("cols", cols)
                .field("rows", rows)
                .finish(),
            Self::SessionSignal { session_id, signal } => f
                .debug_struct("SessionSignal")
                .field("session_id", session_id)
                .field("signal", signal)
                .finish(),
            Self::CancelSession { session_id } => f
                .debug_struct("CancelSession")
                .field("session_id", session_id)
                .finish(),
            Self::SessionExited {
                session_id,
                exit_code,
                signal,
                stderr,
            } => f
                .debug_struct("SessionExited")
                .field("session_id", session_id)
                .field("exit_code", exit_code)
                .field("signal", signal)
                .field("stderr_len", &stderr.as_ref().map(String::len))
                .finish(),
            Self::MountGrant {
                session_id,
                mount_id,
                mount_point,
                export_name,
                read_only,
                ssh_user,
                ssh_private_key_openssh: _,
                ssh_host_pubkey_openssh,
            } => f
                .debug_struct("MountGrant")
                .field("session_id", session_id)
                .field("mount_id", mount_id)
                .field("mount_point", mount_point)
                .field("export_name", export_name)
                .field("read_only", read_only)
                .field("ssh_user", ssh_user)
                .field("ssh_private_key_openssh", &REDACTED)
                .field("ssh_host_pubkey_openssh", ssh_host_pubkey_openssh)
                .finish(),
            Self::MountGrantAck {
                session_id,
                mount_id,
                ok,
                error,
            } => f
                .debug_struct("MountGrantAck")
                .field("session_id", session_id)
                .field("mount_id", mount_id)
                .field("ok", ok)
                .field("error", error)
                .finish(),
            Self::RevokeGrant {
                session_id,
                mount_id,
                force_abort_fuse,
            } => f
                .debug_struct("RevokeGrant")
                .field("session_id", session_id)
                .field("mount_id", mount_id)
                .field("force_abort_fuse", force_abort_fuse)
                .finish(),
            Self::RevokeGrantAck {
                session_id,
                mount_id,
                aborted,
            } => f
                .debug_struct("RevokeGrantAck")
                .field("session_id", session_id)
                .field("mount_id", mount_id)
                .field("aborted", aborted)
                .finish(),
            Self::WorkstationBarrier {
                session_id,
                phase,
                changed_paths,
                overflow_subtree,
            } => f
                .debug_struct("WorkstationBarrier")
                .field("session_id", session_id)
                .field("phase", phase)
                .field("changed_paths", changed_paths)
                .field("overflow_subtree", overflow_subtree)
                .finish(),
            Self::BarrierAck { session_id, seq } => f
                .debug_struct("BarrierAck")
                .field("session_id", session_id)
                .field("seq", seq)
                .finish(),
            Self::StatusSnapshot {
                schema_version,
                session_id,
                lease_generation,
                sequence,
                updated_at_unix,
                expires_at_unix,
                stale,
                account_label,
                workspace_label,
                platform,
                account_type,
                auth_mode,
                payload_json,
            } => f
                .debug_struct("StatusSnapshot")
                .field("schema_version", schema_version)
                .field("session_id", session_id)
                .field("lease_generation", lease_generation)
                .field("sequence", sequence)
                .field("updated_at_unix", updated_at_unix)
                .field("expires_at_unix", expires_at_unix)
                .field("stale", stale)
                .field("account_label", account_label)
                .field("workspace_label", workspace_label)
                .field("platform", platform)
                .field("account_type", account_type)
                .field("auth_mode", auth_mode)
                .field("payload_json", payload_json)
                .finish(),
            Self::InboxDeliver {
                session_id,
                file_id,
                filename,
                sha256_hex,
                size_bytes,
                mime,
                data_b64,
            } => f
                .debug_struct("InboxDeliver")
                .field("session_id", session_id)
                .field("file_id", file_id)
                .field("filename", filename)
                .field("sha256_hex", sha256_hex)
                .field("size_bytes", size_bytes)
                .field("mime", mime)
                .field("data_b64", data_b64)
                .finish(),
            Self::InboxDeliverAck {
                session_id,
                guest_path,
                ok,
                error,
            } => f
                .debug_struct("InboxDeliverAck")
                .field("session_id", session_id)
                .field("guest_path", guest_path)
                .field("ok", ok)
                .field("error", error)
                .finish(),
            Self::InboxPurge { session_id } => f
                .debug_struct("InboxPurge")
                .field("session_id", session_id)
                .finish(),
            Self::WorkflowAssetSync {
                session_id,
                generation,
                files,
                truncated,
            } => f
                .debug_struct("WorkflowAssetSync")
                .field("session_id", session_id)
                .field("generation", generation)
                .field("files", files)
                .field("truncated", truncated)
                .finish(),
            Self::SeedHomeFileChunk {
                session_id,
                rel_path,
                offset,
                total_bytes,
                sha256_hex,
                mtime_secs,
                data_b64,
                eof,
            } => f
                .debug_struct("SeedHomeFileChunk")
                .field("session_id", session_id)
                .field("rel_path", rel_path)
                .field("offset", offset)
                .field("total_bytes", total_bytes)
                .field("sha256_hex", sha256_hex)
                .field("mtime_secs", mtime_secs)
                .field("data_b64", data_b64)
                .field("eof", eof)
                .finish(),
            Self::SeedHomeFileAck {
                session_id,
                rel_path,
                status,
                error,
            } => f
                .debug_struct("SeedHomeFileAck")
                .field("session_id", session_id)
                .field("rel_path", rel_path)
                .field("status", status)
                .field("error", error)
                .finish(),
            Self::SessionSyncRequest {
                account_key,
                provider,
                since_generation,
            } => f
                .debug_struct("SessionSyncRequest")
                .field("account_key", account_key)
                .field("provider", provider)
                .field("since_generation", since_generation)
                .finish(),
            Self::SessionSyncChunk {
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
            } => f
                .debug_struct("SessionSyncChunk")
                .field("account_key", account_key)
                .field("provider", provider)
                .field("kind", kind)
                .field("rel_path", rel_path)
                .field("generation", generation)
                .field("offset", offset)
                .field("total_bytes", total_bytes)
                .field("sha256_hex", sha256_hex)
                .field("data_b64", data_b64)
                .field("eof", eof)
                .finish(),
            Self::SessionSyncAck {
                generation,
                offset,
                durable,
            } => f
                .debug_struct("SessionSyncAck")
                .field("generation", generation)
                .field("offset", offset)
                .field("durable", durable)
                .finish(),
            Self::SessionProjectionWatch {
                session_id,
                account_key,
                provider,
            } => f
                .debug_struct("SessionProjectionWatch")
                .field("session_id", session_id)
                .field("account_key", account_key)
                .field("provider", provider)
                .finish(),
            Self::SessionProjectionReady {
                session_id,
                baseline_files,
            } => f
                .debug_struct("SessionProjectionReady")
                .field("session_id", session_id)
                .field("baseline_files", baseline_files)
                .finish(),
            Self::SessionProjectionDrained {
                session_id,
                synced_chunks,
                synced_files,
            } => f
                .debug_struct("SessionProjectionDrained")
                .field("session_id", session_id)
                .field("synced_chunks", synced_chunks)
                .field("synced_files", synced_files)
                .finish(),
            Self::Shutdown { grace_ms, fstrim } => f
                .debug_struct("Shutdown")
                .field("grace_ms", grace_ms)
                .field("fstrim", fstrim)
                .finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::PROTOCOL_VERSION;
    use serde_json::json;

    #[test]
    fn all_control_message_variants_roundtrip_compact_json_and_frame() {
        let mut env = BTreeMap::new();
        env.insert("LANG".to_string(), "C.UTF-8".to_string());
        env.insert("TERM".to_string(), "xterm-256color".to_string());

        let messages = vec![
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                vm_epoch: 17,
                account_key: "acct-alpha".to_string(),
                client_nonce: "nonce-1234".to_string(),
            },
            ControlMessage::HelloAck {
                vm_epoch: 17,
                guest_version: "8.0.0".to_string(),
                capabilities: vec!["pty".to_string(), "sshfs".to_string()],
            },
            ControlMessage::StartSession {
                session_id: "sess-001".to_string(),
                agent: "claude".to_string(),
                argv: vec!["claude".to_string(), "--resume".to_string()],
                env,
                guest_cwd: "/work/repo".to_string(),
                term: "xterm-256color".to_string(),
                cols: 120,
                rows: 40,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: Some("/run/berth/prompt.txt".to_string()),
                prompt_content: Some("inspect tests".to_string()),
                gateway_loopback_port: 18443,
                session_token: "tok-super-secret-value".to_string(),
                timezone: Some("Asia/Singapore".to_string()),
                locale: Some("en_SG.UTF-8".to_string()),
                strict_region: true,
                workstation_host_os: Some("macos".to_string()),
                workstation_host_arch: Some("aarch64".to_string()),
                workstation_shell: Some("/bin/sh".to_string()),
                workstation_mode: Some("standard".to_string()),
                ephemeral_session_mount_relpath: Some(".claude/projects".to_string()),
            },
            ControlMessage::SessionStarted {
                session_id: "sess-001".to_string(),
                pid: 4242,
            },
            ControlMessage::PtyResize {
                session_id: "sess-001".to_string(),
                cols: 160,
                rows: 48,
            },
            ControlMessage::SessionSignal {
                session_id: "sess-001".to_string(),
                signal: 2,
            },
            ControlMessage::CancelSession {
                session_id: "sess-001".to_string(),
            },
            ControlMessage::SessionExited {
                session_id: "sess-001".to_string(),
                exit_code: 0,
                signal: None,
                stderr: None,
            },
            ControlMessage::MountGrant {
                session_id: "sess-001".to_string(),
                mount_id: "mnt-1".to_string(),
                mount_point: "/work/repo".to_string(),
                export_name: "repo".to_string(),
                read_only: false,
                ssh_user: "berthfs".to_string(),
                ssh_private_key_openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET".to_string(),
                ssh_host_pubkey_openssh: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA".to_string(),
            },
            ControlMessage::MountGrantAck {
                session_id: "sess-001".to_string(),
                mount_id: "mnt-1".to_string(),
                ok: true,
                error: None,
            },
            ControlMessage::RevokeGrant {
                session_id: "sess-001".to_string(),
                mount_id: "mnt-1".to_string(),
                force_abort_fuse: true,
            },
            ControlMessage::RevokeGrantAck {
                session_id: "sess-001".to_string(),
                mount_id: "mnt-1".to_string(),
                aborted: true,
            },
            ControlMessage::WorkstationBarrier {
                session_id: "sess-001".to_string(),
                phase: BarrierPhase::PreDrain,
                changed_paths: vec!["src/main.rs".to_string()],
                overflow_subtree: None,
            },
            ControlMessage::WorkstationBarrier {
                session_id: "sess-001".to_string(),
                phase: BarrierPhase::PostInvalidate,
                changed_paths: vec![],
                overflow_subtree: Some("src/".to_string()),
            },
            ControlMessage::BarrierAck {
                session_id: "sess-001".to_string(),
                seq: 99,
            },
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "sess-001".to_string(),
                lease_generation: 3,
                sequence: 11,
                updated_at_unix: 1_760_000_000,
                expires_at_unix: Some(1_760_003_600),
                stale: false,
                account_label: "work-primary".to_string(),
                workspace_label: "berth-cli".to_string(),
                platform: "linux".to_string(),
                account_type: "oauth".to_string(),
                auth_mode: "gateway".to_string(),
                payload_json: json!({"quota_pct": 87, "active": true}),
            },
            ControlMessage::InboxDeliver {
                session_id: "sess-001".to_string(),
                file_id: "file-1".to_string(),
                filename: "spec.md".to_string(),
                sha256_hex: "deadbeef".to_string(),
                size_bytes: 5,
                mime: "text/markdown".to_string(),
                data_b64: "aGVsbG8=".to_string(),
            },
            ControlMessage::InboxDeliverAck {
                session_id: "sess-001".to_string(),
                guest_path: "/run/berth/inbox/spec.md".to_string(),
                ok: true,
                error: None,
            },
            ControlMessage::InboxPurge {
                session_id: "sess-001".to_string(),
            },
            ControlMessage::WorkflowAssetSync {
                session_id: "sess-001".to_string(),
                generation: 5,
                files: vec![SyncedAssetFile {
                    rel_path: "skills/test/SKILL.md".to_string(),
                    sha256_hex: "cafebabe".to_string(),
                    mode: Some(0o444),
                    data_b64: "IyBTa2lsbA==".to_string(),
                }],
                truncated: Some(false),
            },
            ControlMessage::SeedHomeFileChunk {
                session_id: "sess-001".to_string(),
                rel_path: ".claude/projects/-workspace/sess-abc.jsonl".to_string(),
                offset: 0,
                total_bytes: 3,
                sha256_hex: "deadbeef".to_string(),
                mtime_secs: Some(1_760_000_000),
                data_b64: "e30K".to_string(),
                eof: true,
            },
            ControlMessage::SeedHomeFileAck {
                session_id: "sess-001".to_string(),
                rel_path: ".claude/projects/-workspace/sess-abc.jsonl".to_string(),
                status: "written".to_string(),
                error: None,
            },
            ControlMessage::SessionSyncRequest {
                account_key: "acct-alpha".to_string(),
                provider: "claude-code".to_string(),
                since_generation: 4,
            },
            ControlMessage::SessionSyncChunk {
                account_key: "acct-alpha".to_string(),
                provider: "claude-code".to_string(),
                kind: SyncArtifactKind::Transcript,
                rel_path: "projects/abc/sess-001.jsonl".to_string(),
                generation: 5,
                offset: 0,
                total_bytes: Some(128),
                sha256_hex: "01234567".to_string(),
                data_b64: "e30K".to_string(),
                eof: true,
            },
            ControlMessage::SessionSyncAck {
                generation: 5,
                offset: 128,
                durable: true,
            },
            ControlMessage::SessionProjectionWatch {
                session_id: "sess-001".to_string(),
                account_key: "acct-alpha".to_string(),
                provider: "claude".to_string(),
            },
            ControlMessage::SessionProjectionReady {
                session_id: "sess-001".to_string(),
                baseline_files: 3,
            },
            ControlMessage::SessionProjectionDrained {
                session_id: "sess-001".to_string(),
                synced_chunks: 12,
                synced_files: 2,
            },
            ControlMessage::Shutdown {
                grace_ms: 5000,
                fstrim: true,
            },
            ControlMessage::Error {
                code: "E_POLICY".to_string(),
                message: "workspace is read-only".to_string(),
            },
        ];

        for (idx, msg) in messages.into_iter().enumerate() {
            let envelope = ControlEnvelope::new(idx as u64 + 1, msg);
            let raw = envelope.encode_json_bytes().expect("encode compact json");
            assert!(
                !raw.contains(&b'\n'),
                "compact JSON must not contain pretty-print newlines"
            );
            let decoded = ControlEnvelope::decode_json_bytes(&raw).expect("decode json");
            assert_eq!(decoded, envelope);

            let frame = envelope
                .to_frame(ChannelKind::Control, FrameFlags::DATA, 1, idx as u64)
                .expect("to_frame");
            let from_frame = ControlEnvelope::from_frame(&frame).expect("from_frame");
            assert_eq!(from_frame, envelope);
        }
    }

    #[test]
    fn redacts_sensitive_fields_in_debug_output() {
        let token = "berth_secret_session_token_9876543210";
        let private_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_KEY_MATERIAL_XYZ\n-----END OPENSSH PRIVATE KEY-----";

        let start_env = ControlEnvelope::new(
            1,
            ControlMessage::StartSession {
                session_id: "sess-redact".to_string(),
                agent: "codex".to_string(),
                argv: vec![],
                env: BTreeMap::new(),
                guest_cwd: "/work".to_string(),
                term: "xterm".to_string(),
                cols: 80,
                rows: 24,
                workstation_enabled: false,
                read_only_workspace: true,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 9000,
                session_token: token.to_string(),
                timezone: Some("America/Los_Angeles".to_string()),
                locale: Some("en_US.UTF-8".to_string()),
                strict_region: true,
                workstation_host_os: None,
                workstation_host_arch: None,
                workstation_shell: None,
                workstation_mode: None,
                ephemeral_session_mount_relpath: None,
            },
        );

        let compact_debug = format!("{start_env:?}");
        let pretty_debug = format!("{start_env:#?}");
        for rendered in [&compact_debug, &pretty_debug] {
            assert!(!rendered.contains(token), "session_token leaked in Debug");
            assert!(rendered.contains("sess-redact"));
            assert!(rendered.contains("[REDACTED]"));
        }

        let mount_env = ControlEnvelope::new(
            2,
            ControlMessage::MountGrant {
                session_id: "sess-redact".to_string(),
                mount_id: "m1".to_string(),
                mount_point: "/work".to_string(),
                export_name: "ws".to_string(),
                read_only: false,
                ssh_user: "berthfs".to_string(),
                ssh_private_key_openssh: private_key.to_string(),
                ssh_host_pubkey_openssh: "ssh-ed25519 AAAA_PUBLIC_OK".to_string(),
            },
        );

        let compact_mount = format!("{mount_env:?}");
        let pretty_mount = format!("{mount_env:#?}");
        for rendered in [&compact_mount, &pretty_mount] {
            assert!(
                !rendered.contains("TOP_SECRET_KEY_MATERIAL_XYZ"),
                "ssh_private_key_openssh leaked in Debug"
            );
            assert!(
                !rendered.contains("BEGIN OPENSSH PRIVATE KEY"),
                "private key header leaked in Debug"
            );
            assert!(rendered.contains("ssh-ed25519 AAAA_PUBLIC_OK"));
            assert!(rendered.contains("[REDACTED]"));
        }
    }

    #[test]
    fn enforces_max_control_json_cap_and_rejects_malformed_json() {
        let huge = ControlEnvelope::new(
            1,
            ControlMessage::Error {
                code: "E_BIG".to_string(),
                message: "x".repeat(MAX_CONTROL_JSON_BYTES),
            },
        );
        let err = huge.encode_json_bytes().unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::ControlMessageTooLarge { max, .. } if max == MAX_CONTROL_JSON_BYTES
        ));

        let oversized_raw = vec![b' '; MAX_CONTROL_JSON_BYTES + 1];
        let err = ControlEnvelope::decode_json_bytes(&oversized_raw).unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::ControlMessageTooLarge { len, max }
            if len == MAX_CONTROL_JSON_BYTES + 1 && max == MAX_CONTROL_JSON_BYTES
        ));

        let err = ControlEnvelope::decode_json_bytes(b"{not-valid-json").unwrap_err();
        assert!(matches!(err, ProtocolError::ControlJson(_)));
    }

    #[test]
    fn start_session_v850_fields_roundtrip_and_v840_legacy_json_deserializes_with_defaults() {
        // 1. Legacy v8.4.0 JSON missing all 7 new regional & workstation fields.
        let legacy_json = br#"{"id":7,"payload":{"type":"start_session","session_id":"sess-legacy","agent":"claude","argv":["claude"],"env":{},"guest_cwd":"/workspace","term":"xterm-256color","cols":120,"rows":40,"workstation_enabled":true,"read_only_workspace":false,"prompt_file_path":null,"prompt_content":null,"gateway_loopback_port":18443,"session_token":"tok"}}"#;
        let decoded = ControlEnvelope::decode_json_bytes(legacy_json).expect("decode v8.4.0 json");
        match decoded.payload {
            ControlMessage::StartSession {
                session_id,
                timezone,
                locale,
                strict_region,
                workstation_host_os,
                workstation_host_arch,
                workstation_shell,
                workstation_mode,
                ..
            } => {
                assert_eq!(session_id, "sess-legacy");
                assert_eq!(timezone, None);
                assert_eq!(locale, None);
                assert!(!strict_region);
                assert_eq!(workstation_host_os, None);
                assert_eq!(workstation_host_arch, None);
                assert_eq!(workstation_shell, None);
                assert_eq!(workstation_mode, None);
            }
            other => panic!("expected StartSession, got {other:?}"),
        }

        // 2. Full v8.5.0 payload roundtrip preserves all new fields & omits None fields on wire.
        let full = ControlEnvelope::new(
            8,
            ControlMessage::StartSession {
                session_id: "sess-v850".to_string(),
                agent: "claude".to_string(),
                argv: vec!["claude".to_string()],
                env: BTreeMap::new(),
                guest_cwd: "/workspace".to_string(),
                term: "xterm-256color".to_string(),
                cols: 120,
                rows: 40,
                workstation_enabled: true,
                read_only_workspace: false,
                prompt_file_path: None,
                prompt_content: None,
                gateway_loopback_port: 18443,
                session_token: "secret-v850-tok".to_string(),
                timezone: Some("Asia/Tokyo".to_string()),
                locale: Some("ja_JP.UTF-8".to_string()),
                strict_region: true,
                workstation_host_os: Some("linux".to_string()),
                workstation_host_arch: Some("x86_64".to_string()),
                workstation_shell: Some("/bin/sh".to_string()),
                workstation_mode: Some("standard".to_string()),
                ephemeral_session_mount_relpath: Some(".claude/projects".to_string()),
            },
        );
        let wire = full.encode_json_bytes().expect("encode v8.5.0");
        let rt = ControlEnvelope::decode_json_bytes(&wire).expect("decode v8.5.0");
        assert_eq!(rt, full);
        let debug_str = format!("{full:?}");
        assert!(debug_str.contains("Asia/Tokyo"));
        assert!(debug_str.contains("ja_JP.UTF-8"));
        assert!(debug_str.contains("strict_region: true"));
        assert!(!debug_str.contains("secret-v850-tok"));
    }

    #[test]
    fn r9_p1_06_workflow_asset_sync_distinguishes_legacy_omission_from_explicit_complete() {
        // 1. Raw legacy `87434fb` JSON frame (omitting `truncated`) MUST deserialize
        //    to `truncated: None` so modern guests NEVER prune unknown-completeness batches!
        let legacy_json = br#"{"id":1,"payload":{"type":"workflow_asset_sync","session_id":"sess-legacy","generation":2,"files":[]}}"#;
        let decoded_legacy = ControlEnvelope::decode_json_bytes(legacy_json).expect("decode");
        match decoded_legacy.payload {
            ControlMessage::WorkflowAssetSync { truncated, .. } => {
                assert_eq!(
                    truncated, None,
                    "legacy frame omitting `truncated` MUST decode to None (unknown completeness)"
                );
            }
            other => panic!("expected WorkflowAssetSync, got {other:?}"),
        }

        // 2. Modern explicitly complete generation (`Some(false)`) serializes `"truncated":false`
        //    and roundtrips cleanly (preserving completeness through modern `VmMuxHub` relays).
        let complete = ControlEnvelope::new(
            2,
            ControlMessage::WorkflowAssetSync {
                session_id: "sess-mod".to_string(),
                generation: 3,
                files: Vec::new(),
                truncated: Some(false),
            },
        );
        let wire_complete = complete.encode_json_bytes().expect("encode complete");
        assert!(
            String::from_utf8_lossy(&wire_complete).contains("\"truncated\":false"),
            "explicitly complete generation must emit truncated:false on wire"
        );
        assert_eq!(
            ControlEnvelope::decode_json_bytes(&wire_complete).expect("decode complete"),
            complete
        );

        // 3. Modern explicitly truncated generation (`Some(true)`) roundtrips cleanly.
        let partial = ControlEnvelope::new(
            3,
            ControlMessage::WorkflowAssetSync {
                session_id: "sess-mod".to_string(),
                generation: 4,
                files: Vec::new(),
                truncated: Some(true),
            },
        );
        let wire_partial = partial.encode_json_bytes().expect("encode partial");
        assert!(String::from_utf8_lossy(&wire_partial).contains("\"truncated\":true"));
        assert_eq!(
            ControlEnvelope::decode_json_bytes(&wire_partial).expect("decode partial"),
            partial
        );
    }
}
